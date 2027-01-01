import {
	existsSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { fromBase64, hex, toBase64 } from "./bytes.ts";
import { attested } from "./node/attested.ts";
import { main } from "./node/main.ts";
import { UnpinnedError } from "./pins.ts";
import {
	canonicalJson,
	keyBindingNonce,
	MorseReceiptError,
	receiptKeyId,
	verifyMorseReceipt,
	verifyMorseReceiptBundle,
} from "./receipt.ts";
import { forgeNitro, pinOf } from "./testing/forge.ts";
import { LIST_254 } from "./testing/world.ts";
import type { Cert } from "./x509.ts";

interface GoldenVector {
	name: string;
	environment: string;
	public_key_base64: string;
	key_id: string;
	key_binding_nonce_hex: string;
	canonical_unsigned: string;
	signature_base64: string;
	signed_receipt: Record<string, unknown>;
}

function readVectors(inRepoName: string, stagedName: string): GoldenVector[] {
	const inRepo = new URL(
		`../../../../server/internal/morsereceipt/testdata/${inRepoName}`,
		import.meta.url,
	);
	const staged = new URL(`./testdata/${stagedName}`, import.meta.url);
	const file = existsSync(inRepo) ? inRepo : staged;
	return (JSON.parse(readFileSync(file, "utf8")) as { vectors: GoldenVector[] })
		.vectors;
}

const VECTORS = readVectors("vectors.json", "receipt_vectors.json");

function vector(i: number): GoldenVector {
	const v = VECTORS[i];
	if (!v) throw new Error(`no golden vector ${i}`);
	return v;
}

const nonceOf = (v: GoldenVector) =>
	new Uint8Array(
		(v.key_binding_nonce_hex.match(/.{2}/g) ?? []).map((b) => parseInt(b, 16)),
	);

async function inTempDir(prefix: string, use: (dir: string) => Promise<void>) {
	const dir = mkdtempSync(join(tmpdir(), prefix));
	try {
		await use(dir);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
}

async function runCli(argv: readonly string[], root?: Cert) {
	let out = "";
	let err = "";
	const code = await main(argv, {
		...(root && { root }),
		out: (t) => {
			out += t;
		},
		err: (t) => {
			err += t;
		},
	});
	return { code, out, err };
}

describe("verifyMorseReceipt & offline CLI (MORS-3919)", () => {
	it("verifies all shared golden vectors and rejects tampered payloads", async () => {
		expect(VECTORS.length).toBeGreaterThanOrEqual(3);
		for (const v of VECTORS) {
			const pub = fromBase64(v.public_key_base64);
			expect(pub).toBeDefined();
			if (!pub) return;
			expect(await receiptKeyId(pub)).toBe(v.key_id);
			expect(hex(await keyBindingNonce(v.environment, pub))).toBe(
				v.key_binding_nonce_hex,
			);

			const unsigned = { ...v.signed_receipt };
			delete unsigned.signature;
			expect(canonicalJson(unsigned)).toBe(v.canonical_unsigned);

			const verified = await verifyMorseReceipt(
				JSON.stringify(v.signed_receipt),
				v.public_key_base64,
			);
			expect(verified.environment).toBe(v.environment);
			expect(verified.key_id).toBe(v.key_id);

			const tampered = JSON.stringify(v.signed_receipt).replace(
				verified.response.body_sha256,
				"0".repeat(64),
			);
			await expect(
				verifyMorseReceipt(tampered, v.public_key_base64),
			).rejects.toThrow(MorseReceiptError);
		}
	});
});

function standInBundle(v: GoldenVector) {
	const standInDoc = JSON.stringify({
		object: "proxy_attestation_stand_in",
		environment: "dev",
		nonce: toBase64(nonceOf(v)),
		timestamp: 1765100123000,
	});
	return {
		receipt: v.signed_receipt,
		key_attestation: {
			key_id: v.key_id,
			public_key: v.public_key_base64,
			document: toBase64(new TextEncoder().encode(standInDoc)),
		},
	};
}

describe("verifyMorseReceipt & offline CLI (MORS-3919)", () => {
	it("runs npx @askmorse/verify --receipt offline on valid and tampered bundles", async () => {
		const bundle = standInBundle(vector(1));
		await inTempDir("morse-receipt-cli-", async (dir) => {
			const goodPath = join(dir, "bundle.json");
			writeFileSync(goodPath, JSON.stringify(bundle));

			const ok = await runCli([
				"--receipt",
				goodPath,
				"--env",
				"dev",
				"--allow-stand-in",
			]);
			expect(ok.code).toBe(0);
			expect(ok.err).toBe("");
			expect(ok.out).toContain("mrcpt_fedcba9876543210fedcba9876543210");
			expect(ok.out).toContain("Verified:");

			const badPath = join(dir, "tampered.json");
			writeFileSync(
				badPath,
				JSON.stringify(bundle).replace("claude-sonnet-4", "forged-model"),
			);
			const bad = await runCli([
				"--receipt",
				badPath,
				"--env",
				"dev",
				"--allow-stand-in",
			]);
			expect(bad.code).toBe(1);
			expect(bad.out).toContain("Failed at Receipt:");

			await expect(
				verifyMorseReceiptBundle(JSON.stringify(bundle), {
					environment: "dev",
					allowStandIn: false,
				}),
			).rejects.toThrow(MorseReceiptError);
		});
	});
});

async function pinnedNitroBundle(v: GoldenVector) {
	const now = new Date(1765100000 * 1000);
	const forge = await forgeNitro(now);
	const pcr0 = (v.signed_receipt.enclave as { pcr0: string }).pcr0;
	const pcr1 = "11".repeat(48);
	const pcr2 = "22".repeat(48);
	const doc = await forge.document({
		timestamp: now.getTime(),
		publicKey: new Uint8Array(32).fill(0x42),
		environment: "prod",
		pcrs: { pcr0, pcr1, pcr2 },
		nonce: nonceOf(v),
	});
	const bundle = {
		receipt: v.signed_receipt,
		key_attestation: {
			key_id: v.key_id,
			public_key: v.public_key_base64,
			document: toBase64(doc),
		},
	};
	return { forge, bundle, pcr0, pcr1, pcr2 };
}

describe("verifyMorseReceipt & offline CLI (MORS-3919)", () => {
	it("accepts a pinned Nitro COSE_Sign1 bundle and rejects an unpinned Nitro image (F1)", async () => {
		const { forge, bundle, pcr0, pcr1, pcr2 } = await pinnedNitroBundle(
			vector(0),
		);
		const pinned = [pinOf({ environment: "prod", pcr0, pcr1, pcr2 })];
		const ok = await verifyMorseReceiptBundle(JSON.stringify(bundle), {
			environment: "prod",
			root: forge.root,
			pins: pinned,
			checkFreshness: false,
		});
		expect(ok.receipt.receipt_id).toBe(
			"mrcpt_0123456789abcdef0123456789abcdef",
		);

		const otherPin = [
			pinOf({ environment: "prod", pcr0: "ff".repeat(48), pcr1, pcr2 }),
		];
		await expect(
			verifyMorseReceiptBundle(JSON.stringify(bundle), {
				environment: "prod",
				root: forge.root,
				pins: otherPin,
				checkFreshness: false,
			}),
		).rejects.toThrow(UnpinnedError);

		await inTempDir("morse-receipt-unpinned-", async (dir) => {
			const bundlePath = join(dir, "bundle.json");
			writeFileSync(bundlePath, JSON.stringify(bundle));
			const pinsPath = join(dir, "pins.json");
			writeFileSync(pinsPath, JSON.stringify(otherPin));

			const noPins = await runCli(["--receipt", bundlePath], forge.root);
			expect(noPins.code).toBe(2);
			expect(noPins.err).toContain("No --pins file");

			const unpinned = await runCli(
				["--receipt", bundlePath, "--pins", pinsPath],
				forge.root,
			);
			expect(unpinned.code).toBe(1);
			expect(unpinned.out).toContain("Failed at Receipt:");
		});
	});
});

interface SignedImage {
	readonly pcr0: string;
	readonly pcr1: string;
	readonly pcr2: string;
	readonly revoked: boolean;
}

async function resignedReceipt(
	v: GoldenVector,
	image: SignedImage,
	signedAtSec: number,
) {
	const { generateKeyPairSync, sign } = await import("node:crypto");
	const { publicKey, privateKey } = generateKeyPairSync("ed25519");
	const spki = publicKey.export({ type: "spki", format: "der" });
	const rawPub = new Uint8Array(spki.subarray(spki.length - 32));
	const keyId = await receiptKeyId(rawPub);
	const unsigned: Record<string, unknown> = {
		...v.signed_receipt,
		issued_at: signedAtSec,
		key_id: keyId,
		enclave: {
			...(v.signed_receipt.enclave as Record<string, unknown>),
			pcr0: image.pcr0,
		},
	};
	delete unsigned.signature;
	const sig = sign(
		null,
		Buffer.from(`morse-receipt/1\x00${canonicalJson(unsigned)}`),
		privateKey,
	);
	const signedReceipt = {
		...unsigned,
		signature: toBase64(new Uint8Array(sig)),
	};
	return { signedReceipt, rawPub, keyId };
}

async function statementBundles(
	v: GoldenVector,
	stmtObj: { images: SignedImage[] },
	image: SignedImage,
) {
	const signedAtSec = Math.floor(Date.parse("2026-11-10T10:58:58Z") / 1000);
	const forge = await forgeNitro(new Date(signedAtSec * 1000));
	const { signedReceipt, rawPub, keyId } = await resignedReceipt(
		v,
		image,
		signedAtSec,
	);
	const nonceBytes = await keyBindingNonce("prod", rawPub);
	const documentFor = (pcrs: { pcr0: string; pcr1: string; pcr2: string }) =>
		forge.document({
			timestamp: signedAtSec * 1000,
			publicKey: new Uint8Array(32).fill(0x42),
			environment: "prod",
			pcrs,
			nonce: nonceBytes,
		});
	const boundDoc = await documentFor({
		pcr0: image.pcr0,
		pcr1: image.pcr1,
		pcr2: image.pcr2,
	});
	const unpinnedBoundDoc = await documentFor({
		pcr0: "ee".repeat(48),
		pcr1: "ee".repeat(48),
		pcr2: "ee".repeat(48),
	});
	const goodBundle = {
		receipt: signedReceipt,
		key_attestation: {
			kind: "nitro",
			key_id: keyId,
			public_key: toBase64(rawPub),
			document: toBase64(boundDoc),
		},
		enclave_statement: {
			statement: stmtObj,
			bundle: JSON.parse(LIST_254.bundle.toString("utf8")),
		},
	};
	const badPcrBundle = {
		...goodBundle,
		key_attestation: {
			...goodBundle.key_attestation,
			document: toBase64(unpinnedBoundDoc),
		},
	};
	return { root: forge.root, goodBundle, badPcrBundle };
}

describe("verifyMorseReceipt & offline CLI (MORS-3919)", () => {
	it("CLI default --receipt verifies a genuine bundle with embedded signed enclave_statement and no --pins (F19)", async () => {
		const stmtObj = JSON.parse(LIST_254.statement.toString("utf8")) as {
			images: SignedImage[];
		};
		const activeImg = stmtObj.images.find((img) => !img.revoked);
		expect(activeImg).toBeDefined();
		if (!activeImg) return;
		const { root, goodBundle, badPcrBundle } = await statementBundles(
			vector(0),
			stmtObj,
			activeImg,
		);

		await inTempDir("morse-receipt-stmt-", async (dir) => {
			const goodPath = join(dir, "good.json");
			const badPath = join(dir, "bad.json");
			writeFileSync(goodPath, JSON.stringify(goodBundle));
			writeFileSync(badPath, JSON.stringify(badPcrBundle));

			const good = await runCli(["--receipt", goodPath], root);
			expect(good.err).toBe("");
			expect(good.out).toContain("Verified");
			expect(good.code).toBe(0);

			const bad = await runCli(["--receipt", badPath], root);
			expect(bad.code).toBe(1);
			expect(bad.out).toContain("Failed at Receipt:");
		});
	});
});

describe("verifyMorseReceipt & offline CLI (MORS-3919)", () => {
	it("attested() caches one fetch per origin, and a receipt hook gets its own (F24)", () => {
		const a = attested({ origin: "https://inference.trymorse.ai" });
		const b = attested({ origin: "https://inference.trymorse.ai" });
		expect(a).toBe(b);
		const withHook = attested({
			origin: "https://inference.trymorse.ai",
			onReceipt: () => {},
		});
		expect(withHook).not.toBe(a);
		expect(attested({ origin: "https://inference.trymorse.ai" })).toBe(a);
	});

	it("verifies shared ML-DSA-65 v2 golden vectors, bundles, and rejects cross-version keys", async () => {
		const mldsaVectors = readVectors(
			"vectors_mldsa65.json",
			"receipt_vectors_mldsa65.json",
		);
		expect(mldsaVectors.length).toBeGreaterThanOrEqual(2);
		const v1 = vector(0);
		for (const v of mldsaVectors) {
			const pub = fromBase64(v.public_key_base64);
			expect(pub?.byteLength).toBe(1952);
			if (!pub) return;
			expect(await receiptKeyId(pub)).toBe(v.key_id);
			expect(hex(await keyBindingNonce(v.environment, pub))).toBe(
				v.key_binding_nonce_hex,
			);
			const verified = await verifyMorseReceipt(
				JSON.stringify(v.signed_receipt),
				v.public_key_base64,
			);
			expect(verified.version).toBe(2);
			expect(verified.key_id).toBe(v.key_id);

			await expect(
				verifyMorseReceipt(
					JSON.stringify(v.signed_receipt),
					v1.public_key_base64,
				),
			).rejects.toThrow(MorseReceiptError);
			await expect(
				verifyMorseReceipt(
					JSON.stringify(v1.signed_receipt),
					v.public_key_base64,
				),
			).rejects.toThrow(MorseReceiptError);

			const tampered = JSON.stringify(v.signed_receipt).replace(
				verified.response.body_sha256,
				"0".repeat(64),
			);
			await expect(
				verifyMorseReceipt(tampered, v.public_key_base64),
			).rejects.toThrow(MorseReceiptError);
		}
		const mlBundle = standInBundle(mldsaVectors[1] as GoldenVector);
		const bOk = await verifyMorseReceiptBundle(JSON.stringify(mlBundle), {
			environment: "dev",
			allowStandIn: true,
		});
		expect(bOk.receipt.version).toBe(2);
	});
});
