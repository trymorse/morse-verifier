import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { x25519 } from "@noble/curves/ed25519.js";
import { AsnConvert, OctetString } from "@peculiar/asn1-schema";
import * as x509 from "@peculiar/asn1-x509";
import { expect, it } from "vitest";
import * as att from "./attestation.ts";
import { type Bytes, hex, toBase64, unhex } from "./bytes.ts";
import { decodeCbor } from "./cbor.ts";
import { NITRO_ROOT } from "./nitro_root.ts";
import { verifySignedList } from "./node/signed_list.ts";
import { SIGSTORE_TRUSTED_ROOT } from "./node/sigstore_root.ts";
import { readCheckpoint } from "./note.ts";
import { parseEnclavePins } from "./pins.ts";
import { xwingPublicKey } from "./seal.ts";
import * as fg from "./testing/forge.ts";
import * as r2 from "./testing/rekor_v2.ts";
import { LIST_254 } from "./testing/world.ts";
import { parseCert, verifyChain } from "./x509.ts";

const [MIN, HOUR] = [60_000, 3_600_000];
const [DAY, OID] = [24 * HOUR, "1.2.840.10045.4.3.3"];
const DER_NOW = new Date("2026-10-01T09:00:00Z");
const NOW = Date.parse("2026-11-10T11:00:00Z");
const N384 = BigInt(
	"0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
);
const DEV: att.ProxyTrustAnchors = {
	environment: "dev",
	pins: [fg.pinOf()],
	root: NITRO_ROOT,
	standIns: true,
};
const eq = (a: unknown, b: unknown, m?: string) => expect(a, m).toEqual(b);
const is = (a: unknown, b: unknown, m?: string) => expect(a, m).toBe(b);
const th = (f: () => unknown, r?: RegExp | string) => expect(f).toThrow(r);
const xkey = (): Bytes => x25519.getPublicKey(x25519.utils.randomSecretKey());
const hb = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const cat = (...p: Uint8Array[]) => Uint8Array.from(p.flatMap((x) => [...x]));
const tlv = (tag: number, b: Uint8Array) => {
	const len = b.length < 0x80 ? [b.length] : [0x81, b.length];
	return cat(new Uint8Array([tag, ...len]), b);
};
const s0 = (b: Uint8Array) => {
	let i = 0;
	while (i < b.length - 1 && b[i] === 0) i += 1;
	return b.subarray(i);
};
const mI = (raw: Uint8Array) => {
	const v = s0(raw);
	return tlv(0x02, (v[0] ?? 0) & 0x80 ? cat(new Uint8Array([0]), v) : v);
};
const seq = (...p: Uint8Array[]) => tlv(0x30, cat(...p));
const rs = (r: Uint8Array, s: Uint8Array) => seq(mI(r), mI(s));
const big = (b: Uint8Array) =>
	BigInt(`0x${Buffer.from(b).toString("hex") || "0"}`);
const toB = (n: bigint, sz = 48) => hb(n.toString(16).padStart(sz * 2, "0"));
type SigEnc = (sig: { r: Uint8Array; s: Uint8Array }) => Uint8Array;
const z2 = hb("0000");
const longR = (r: Uint8Array, s: Uint8Array) => {
	const v = mI(r).subarray(2);
	return seq(new Uint8Array([0x02, 0x81, v.length]), v, mI(s));
};
const DER_CASES: readonly [string, SigEnc, boolean][] = [
	["minimal DER (control)", ({ r, s }) => rs(r, s), true],
	["high-s twin", ({ r, s }) => rs(r, toB(N384 - big(s))), true],
	["trailing bytes", ({ r, s }) => cat(rs(r, s), z2), false],
	["third INTEGER", ({ r, s }) => seq(mI(r), mI(s), hb("020100")), false],
	["negative r", ({ r, s }) => seq(tlv(0x02, s0(r)), mI(s)), false],
	[
		"extra leading 0x00",
		({ r, s }) => seq(tlv(0x02, cat(z2, s0(r))), mI(s)),
		false,
	],
	["long-form length", ({ r, s }) => longR(r, s), false],
	[
		"indefinite SEQUENCE",
		({ r, s }) => cat(hb("3080"), mI(r), mI(s), z2),
		false,
	],
	["SET not SEQUENCE", ({ r, s }) => tlv(0x31, cat(mI(r), mI(s))), false],
	["OCTET STRING r", ({ r, s }) => seq(tlv(0x04, s0(r)), mI(s)), false],
	["r and s swapped", ({ r, s }) => rs(s, r), false],
	["r = 0", ({ s }) => seq(hb("020100"), mI(s)), false],
	["r + n (49 bytes)", ({ r, s }) => rs(toB(big(r) + N384, 49), s), false],
];
const ALG = new x509.AlgorithmIdentifier({ algorithm: OID });
const ser = (v: object) => AsnConvert.serialize(v);
const cn = (utf8String: string) => {
	const value = new x509.AttributeValue({ utf8String });
	const atv = new x509.AttributeTypeAndValue({ type: "2.5.4.3", value });
	return new x509.Name([new x509.RelativeDistinguishedName([atv])]);
};
const cExt = (extnID: string, v: object) =>
	new x509.Extension({
		extnID,
		critical: true,
		extnValue: new OctetString(ser(v)),
	});
const makeTbs = (
	sub: string,
	iss: string,
	spki: x509.SubjectPublicKeyInfo,
	ca: boolean,
) => {
	const ku = x509.KeyUsageFlags;
	const caKu = new x509.KeyUsage(ku.keyCertSign | ku.cRLSign);
	const bc = new x509.BasicConstraints({ cA: true });
	const exts = ca
		? [cExt(x509.id_ce_basicConstraints, bc), cExt(x509.id_ce_keyUsage, caKu)]
		: [cExt(x509.id_ce_keyUsage, new x509.KeyUsage(ku.digitalSignature))];
	const t = DER_NOW.getTime();
	const validity = new x509.Validity({
		notBefore: new Date(t - HOUR),
		notAfter: new Date(t + HOUR),
	});
	return new x509.TBSCertificate({
		version: x509.Version.v3,
		serialNumber: new Uint8Array([1, 2, 3, 4]).buffer,
		signature: ALG,
		issuer: cn(iss),
		validity,
		subject: cn(sub),
		subjectPublicKeyInfo: spki,
		extensions: new x509.Extensions(exts),
	});
};
const certBytes = (tbs: x509.TBSCertificate, sig: Uint8Array) => {
	const c = new Uint8Array(sig);
	const cert = new x509.Certificate({
		tbsCertificate: tbs,
		signatureAlgorithm: ALG,
		signatureValue: c.buffer,
	});
	return new Uint8Array(ser(cert));
};
async function signDerChain(encode: SigEnc, needHighR: boolean) {
	const subtle = crypto.subtle;
	const gen = () =>
		subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, [
			"sign",
			"verify",
		]);
	const spki = async (k: CryptoKey) =>
		AsnConvert.parse(
			await subtle.exportKey("spki", k),
			x509.SubjectPublicKeyInfo,
		);
	const sign = async (k: CryptoKey, tbs: x509.TBSCertificate) => {
		const raw = await subtle.sign(
			{ name: "ECDSA", hash: "SHA-384" },
			k,
			new Uint8Array(ser(tbs)),
		);
		return new Uint8Array(raw);
	};
	const [ak, lk] = await Promise.all([gen(), gen()]);
	const aTbs = makeTbs("Anchor", "Anchor", await spki(ak.publicKey), true);
	const aSig = await sign(ak.privateKey, aTbs);
	const anchor = parseCert(
		certBytes(aTbs, rs(aSig.slice(0, 48), aSig.slice(48))),
	);
	const lTbs = makeTbs("Leaf", "Anchor", await spki(lk.publicKey), false);
	for (;;) {
		const raw = await sign(ak.privateKey, lTbs);
		const sig = { r: raw.slice(0, 48), s: raw.slice(48) };
		const high = ((sig.r[0] ?? 0) & 0x80) !== 0;
		const sHigh = ((s0(sig.r)[0] ?? 0) & 0x80) !== 0;
		if ((needHighR && !high) || (!needHighR && sHigh)) continue;
		return { anchor, leafDer: certBytes(lTbs, encode(sig)) };
	}
}
it("decodes valid indefinite-length CBOR items and refuses malformed or over-nested inputs", () => {
	const mp = <K, V>(...e: [K, V][]) => new Map<K, V>(e);
	const valid: readonly [string, unknown][] = [
		["bf6161016162820203ff", mp<string, unknown>(["a", 1], ["b", [2, 3]])],
		["bfff", new Map()],
		["9f018202039f04ffff", [1, [2, 3], [4]]],
		["9fff", []],
		["5f420102410340ff", Uint8Array.of(1, 2, 3)],
		["5fff", new Uint8Array()],
		["7f626869612160ff", "hi!"],
		["bf62c2a1a10102ff", mp<string, unknown>(["¡", mp([1, 2])])],
	];
	for (const [h, want] of valid) eq(decodeCbor(unhex(h)), want);
	const badGroups: readonly [RegExp, readonly string[]][] = [
		[/break outside/, ["ff", "8201ff", "bf01ff"]],
		[/ends early/, ["9f0102", "bf0102"]],
		[/chunk of another type/, ["5f6161ff", "7f4161ff", "5f5fffff"]],
		[/not valid for encoding utf-8/, ["7f61c261a1ff"]],
		[/additional information 31 on major type 0/, ["1f"]],
		[/additional information 31 on major type 1/, ["3f"]],
		[/additional information 31 on major type 6/, ["df01"]],
		[/repeats key 1/, ["bf01020103ff"]],
		[/neither integer nor text/, ["bf410101ff"]],
		[/bytes follow/, ["9fff00"]],
	];
	for (const [re, hs] of badGroups)
		for (const h of hs) th(() => decodeCbor(unhex(h)), re);
	const nest = (n: number) => unhex(`${"9f".repeat(n)}01${"ff".repeat(n)}`);
	expect(() => decodeCbor(nest(16))).not.toThrow();
	th(() => decodeCbor(nest(17)), /nests too deep/);
});
it("parses valid signed-note checkpoints and rejects malformed notes and non-strict pins", () => {
	const root = toBase64(new Uint8Array(32).fill(7));
	const sig = toBase64(new Uint8Array(68).fill(9));
	const [t, l] = [`log.test\n5\n${root}\n`, `— log.test ${sig}`];
	const p = readCheckpoint(`${t}\n${l}\n${l}\n`);
	if ("malformed" in p) throw new Error(p.malformed);
	eq([p.text, p.origin, p.size], [t, "log.test", 5n]);
	eq([toBase64(p.root), p.signatures.length], [root, 2]);
	eq(p.signatures[0]?.hash, new Uint8Array(4).fill(9));
	const b = (s: string) => `${t}\n${s}`;
	const row = (s: string) => `log.test\n${s}\n\n${l}\n`;
	const bad = [
		b(`${l}\r\n`),
		`log.test\0\n5\n${root}\n\n${l}\n`,
		t,
		b(l),
		b(`${l}\n\n${l}\n`),
		row(`5\n${root}\next\n`),
		b(`${l.slice(2)}\n`),
		b(`x ${l}\n`),
		b(`— log+test ${sig}\n`),
		b(`— log.test ${sig.replace(/=+$/, "")}\n`),
		b(`— log.test ${toBase64(new Uint8Array(4))}\n`),
		row("5"),
		row(`05\n${root}`),
		row(`18446744073709551616\n${root}`),
		row(`5\n${toBase64(new Uint8Array(31))}`),
		b(`${l}\n`.repeat(101)),
	];
	for (const s of bad) expect(readCheckpoint(s)).toHaveProperty("malformed");
	const pin = fg.pinOf();
	th(() => parseEnclavePins([{ ...pin, signed_by: "someone" }]));
	th(() => parseEnclavePins([pin, { revoked: true }]));
});
const si = (m: number, ex: Partial<Parameters<typeof fg.standIn>[0]> = {}) =>
	fg.standIn({ publicKey: xkey(), timestamp: NOW - m * MIN, ...ex });
const vfy = (i: string[], t = DEV, x?: string[]) =>
	att.verifyInstances(i, t, NOW, x);
it("verifies stand-in instances, caps at 4 deduped keys, and binds X-Wing keys", async () => {
	const [a, b, rep] = [xkey(), xkey(), xkey()];
	const sIn = [
		si(9, { publicKey: a }),
		si(1, { publicKey: b }),
		"not base64!",
		si(0, { environment: "prod" }),
	];
	const ord = await vfy(sIn);
	eq(
		ord.keys.map((k) => hex(k.publicKey)),
		[hex(b), hex(a)],
	);
	is(ord.expiresAt, NOW + 21 * MIN);
	const five = Array.from({ length: 5 }, (_, i) => si(3 + i));
	const cap = await vfy([
		si(2, { publicKey: rep }),
		si(1, { publicKey: rep }),
		...five,
	]);
	eq([cap.keys.length, cap.keys[0]?.issuedAt], [4, NOW - MIN]);
	const b0 = toBase64(new Uint8Array([0x84, 0x40]));
	const ref = await vfy([si(0), b0], { ...DEV, standIns: false }).catch(
		(e: unknown) => e,
	);
	expect(ref).toBeInstanceOf(att.UnattestedError);
	if (ref instanceof att.UnattestedError) {
		is(ref.unpinned, false);
		const rMsgs = ref.refusals.map((r) => r.message);
		eq(rMsgs, [
			expect.stringMatching(/stand-in document, which this build refuses/),
			expect.stringMatching(/CBOR ends early/),
		]);
	}
	const xw = () => xwingPublicKey(crypto.getRandomValues(new Uint8Array(32)));
	const [ka, kb, forged] = [xw(), xw(), xw()];
	const xwIn = [si(1, { xwingPublicKey: ka }), si(2, { xwingPublicKey: kb })];
	const bound = await vfy(xwIn, DEV, [toBase64(kb), "", toBase64(ka)]);
	const gotXw = bound.keys.map((k) =>
		hex(k.xwing?.publicKey ?? new Uint8Array()),
	);
	eq(gotXw, [hex(ka), hex(kb)]);
	const unb = await vfy([si(0), si(1, { xwingPublicKey: ka })], DEV, [
		toBase64(forged),
	]);
	eq(
		unb.keys.map((k) => k.xwing),
		[undefined, undefined],
	);
	is(Boolean(unb.keys[1]?.xwingSha256), true);
});
it("verifies Nitro documents and attributes refusal stages accurately", async () => {
	const mkF = () => fg.forgeNitro(new Date(NOW));
	const [forge, other] = await Promise.all([mkF(), mkF()]);
	const doc = async (o: Partial<fg.DocumentOptions> = {}) => {
		const b = await forge.document({
			timestamp: NOW - MIN,
			publicKey: xkey(),
			...o,
		});
		return toBase64(b);
	};
	const trust: att.ProxyTrustAnchors = {
		...DEV,
		standIns: false,
		root: forge.root,
	};
	const pk = xkey();
	const ok = await vfy([await doc({ publicKey: pk })], trust);
	eq(
		ok.keys.map((k) => hex(k.publicKey)),
		[hex(pk)],
	);
	const z48 = "00".repeat(48);
	const b0Pin = { pins: [fg.pinOf({ pcr0: "b0".repeat(48) })] };
	const cases: [string[], string, Partial<att.ProxyTrustAnchors>?, boolean?][] =
		[
			[[], "no_instance"],
			[[toBase64(new Uint8Array([0x84, 0x40]))], "doc_other"],
			[[await doc({ timestamp: NOW - 31 * MIN })], "doc_stale"],
			[[await doc({ timestamp: NOW + 6 * MIN })], "doc_clock_ahead"],
			[[await doc({ signWith: "stranger" })], "doc_signature"],
			[[await doc()], "doc_chain", { root: other.root }],
			[[await doc({ alg: -7 })], "doc_unreadable"],
			[[await doc({ pcrs: { pcr0: z48, pcr1: z48, pcr2: z48 } })], "doc_image"],
			[[await doc()], "doc_image", { pins: [fg.pinOf({ revoked: true })] }],
			[[await doc()], "doc_unpinned", b0Pin, true],
			[[await doc({ userData: new Uint8Array(8) })], "doc_key"],
		];
	for (const [inst, check, over, unpinned = false] of cases) {
		const got = await vfy(inst, { ...trust, ...over }).then(
			() => ({ check: "attested", unpinned: false }),
			(e: unknown) =>
				e instanceof att.UnattestedError
					? { check: e.check, unpinned: e.unpinned }
					: { check: "other", unpinned: false },
		);
		eq(got, { check, unpinned });
	}
});
it("accepts only minimal DER ECDSA signatures in X.509 certificate chains", async () => {
	const refused =
		"refused: certificate 0 is signed by neither the next one nor the pinned anchor";
	for (const [name, encode, accepted] of DER_CASES) {
		const { anchor, leafDer } = await signDerChain(
			encode,
			name.startsWith("negative"),
		);
		const res = await verifyChain([parseCert(leafDer)], anchor, DER_NOW).then(
			() => "accepted",
			(e: unknown) => `refused: ${e instanceof Error ? e.message : String(e)}`,
		);
		is(res, accepted ? "accepted" : refused, name);
	}
});
const { FULCIO: F, WORKFLOW_URI: W, COMMIT: C, SIGNED: S, EXPIRED: E } = r2;
const OTHER_C = "badbad".padEnd(40, "0");
const RUN = "https://github.com/trymorse/morse-pins/actions/runs/19000000001";
const verifyForged = (f: r2.Forgery = {}, now = r2.AT) =>
	r2.underTestRoot(() => verifySignedList(r2.forgeList(f), now, r2.TEST_TRUST));
const refusalOf = (f: r2.Forgery, now = r2.AT) => {
	try {
		verifyForged(f, now);
		return "accepted";
	} catch (e) {
		return e instanceof Error ? e.message : String(e);
	}
};
const sE = (n: number, ...vs: string[]): r2.Forgery => ({
	extensions: r2.replacing(`${F}${n}`, ...vs.map((v) => r2.fulcio(n, v))),
});
const repE = (id: string, ...es: r2.Ext[]): r2.Forgery => ({
	extensions: r2.replacing(id, ...es),
});
const fE = (n: number, ...es: r2.Ext[]) => repE(`${F}${n}`, ...es);
const rE = (n: number, v: string): r2.Ext => ({
	id: `${F}${n}`,
	critical: false,
	value: Buffer.from(v),
});
const EKU = r2.EXTENSION.EXT_KEY_USAGE;
const NO_CODE = "is signed with a certificate not issued for code signing";
const CRIT = (id: string) =>
	`is signed with a certificate whose extension ${id} is critical, which nothing here reads`;
const NO_UTF8 = (n: number) =>
	`has a certificate with no single UTF8String ${F}${n}`;
const BAD_ISS = `has a certificate whose ${F}1 is another issuer`;
const CHAIN = "doesn't verify: Failed to verify certificate chain";
const DEV_U = W.replace("heads/main", "heads/dev");
const ISS8 = r2.FULCIO_VALUES[8] ?? "";
const ext = (f: (es: readonly r2.Ext[]) => readonly r2.Ext[]): r2.Forgery => ({
	extensions: f,
});
const critExt = { id: "1.2.3.4", critical: true, value: Buffer.from([5, 0]) };
const sf = (e: r2.Ext) => (e.id === EKU ? r2.spelledOutFalse(e) : e);
const FORGED_CASES: readonly [r2.Forgery, string][] = [
	[repE(EKU, r2.extKeyUsage("1.3.6.1.5.5.7.3.1")), NO_CODE],
	[repE(EKU), NO_CODE],
	[ext((es) => [...es, critExt]), CRIT("1.2.3.4")],
	[fE(9, { ...r2.fulcio(9, W), critical: true }), CRIT(`${F}9`)],
	[
		ext((es) => es.map(sf)),
		"is signed with a certificate that is not distinguished-encoded",
	],
	[
		{ innerAlgorithm: r2.ECDSA_SHA384 },
		"is signed with a certificate whose two signature algorithms differ",
	],
	[
		repE(r2.EXTENSION.SUBJECT_ALT_NAME, r2.subjectAltName(DEV_U)),
		`was signed as URI:${DEV_U}, not Morse's pins workflow`,
	],
	...(
		[
			[8, "https://accounts.google.com"],
			[9, W.replace("sign.yml", "release.yml")],
			[11, "self-hosted"],
			[12, "https://github.com/trymorse/morse-pins-fork"],
			[14, "refs/heads/dev"],
			[15, "1"],
			[17, "1"],
			[18, W.replace("heads/main", "tags/v1")],
		] as const
	).map(([n, v]): [r2.Forgery, string] => [
		sE(n, v),
		`has a certificate whose ${F}${n} is ${v}, not ${r2.FULCIO_VALUES[n]}`,
	]),
	[fE(9), NO_UTF8(9)],
	[sE(14, "refs/heads/main", "refs/heads/main"), NO_UTF8(14)],
	[fE(11, rE(11, "github-hosted")), NO_UTF8(11)],
	[fE(13), NO_UTF8(13)],
	[fE(1, rE(1, "https://accounts.google.com")), BAD_ISS],
	[fE(1, rE(1, ISS8), rE(1, ISS8)), BAD_ISS],
	...["workflow_dispatch", "pull_request_target"].map(
		(ev): [r2.Forgery, string] => [
			sE(20, ev),
			`was signed by a run started by ${ev}`,
		],
	),
	...[
		`${RUN}/attempts/2`,
		`${RUN.replace("morse-pins", "morse-pinz")}/attempts/1`,
		`${RUN}/attempts/1/jobs/2`,
	].map((u): [r2.Forgery, string] => [
		sE(21, u),
		`was signed by ${u}, not a first-attempt run of trymorse/morse-pins`,
	]),
	[
		sE(19, OTHER_C),
		`was signed by a workflow at ${OTHER_C}, not the source commit ${C}`,
	],
	[
		{ pinsCommit: OTHER_C },
		`names pins commit ${OTHER_C}, but its certificate was issued for ${C}`,
	],
	[{ untrustedCa: true }, CHAIN],
	[{ timestampAt: E + MIN }, CHAIN],
	[{ sct: "none" }, "doesn't verify: expected 1 SCTs, got 0"],
	[{ sct: "untrusted" }, "doesn't verify: SCT verification failed"],
	[
		{ cosignedAt: [S, S, E + 1000] },
		"is cosigned by fewer than 3 witnesses before its certificate expired",
	],
];
it("verifies valid forged lists and refuses every forged certificate and clock violation", () => {
	expect(verifyForged()).toMatchObject({
		sequence: 9,
		pinsCommit: C,
		logIndex: "5",
		signedAt: S,
		witnesses: 3,
	});
	const allowed: readonly r2.Forgery[] = [
		fE(1),
		sE(20, "push"),
		{ cosignedAt: [S, S, E] },
		repE(EKU, r2.extKeyUsage("1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.3")),
	];
	for (const f of allowed) is(verifyForged(f).sequence, 9);
	for (const [f, want] of FORGED_CASES) is(refusalOf(f), want);
	is(
		refusalOf({}, S + 7 * DAY + MIN),
		"was signed 7 days ago, and the check refuses a list more than 7 days old",
	);
	is(
		refusalOf({}, S - 6 * MIN),
		"was signed 6 min ahead of this machine's clock",
	);
	const bad = r2.forgeList();
	const b64 = Buffer.from("not a certificate").toString("base64");
	bad.bundle.verificationMaterial.certificate.rawBytes = b64;
	const vBad = () => verifySignedList(bad, r2.AT, r2.TEST_TRUST);
	th(
		() => r2.underTestRoot(vBad),
		/^is signed with a certificate that isn't X\.509$/,
	);
});
it("restores Sigstore's root after underTestRoot and ships no test hooks in the package build", () => {
	const v0 = () => verifySignedList(r2.forgeList(), r2.AT, r2.TEST_TRUST);
	th(v0, /^doesn't verify: /);
	const before = structuredClone(SIGSTORE_TRUSTED_ROOT);
	r2.underTestRoot(() => eq(SIGSTORE_TRUSTED_ROOT, r2.TEST_TRUSTED_ROOT));
	eq(SIGSTORE_TRUSTED_ROOT, before);
	const boom = () => {
		throw new Error("inside");
	};
	th(() => r2.underTestRoot(boom), "inside");
	eq(SIGSTORE_TRUSTED_ROOT, before);
	const b = JSON.parse(LIST_254.bundle.toString("utf8"));
	const l254 = { commit: "0".repeat(40), ...LIST_254, bundle: b };
	is(verifySignedList(l254, NOW).sequence, 254);
	const pkg = fileURLToPath(new URL("..", import.meta.url));
	const out = mkdtempSync(join(tmpdir(), "verifier-build-"));
	try {
		const tsc = createRequire(import.meta.url).resolve("typescript/bin/tsc");
		const args = [tsc, "-p", join(pkg, "tsconfig.build.json"), "--outDir", out];
		execFileSync(process.execPath, args, { cwd: pkg, stdio: "pipe" });
		const files = readdirSync(out, { recursive: true, encoding: "utf8" });
		expect(files).toContain(join("node", "signed_list.js"));
		const leakRe =
			/underTestRoot|TEST_TRUSTED_ROOT|rekor_v2|testing\/|test\.example/;
		const badF = files.filter((f) => /testing|rekor_v2|\.test\./.test(f));
		const leaked = files.filter((f) => {
			if (!f.endsWith(".js") && !f.endsWith(".d.ts")) return false;
			return leakRe.test(readFileSync(join(out, f), "utf8"));
		});
		eq([badF, leaked], [[], []]);
	} finally {
		rmSync(out, { recursive: true, force: true });
	}
}, 60_000);
