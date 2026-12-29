import { readFileSync } from "node:fs";
import { x25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";
import { type Bytes, concat, hex, unhex } from "./bytes.ts";
import {
	frameKeys,
	frameNonce,
	headJson,
	hpkeExport,
	hpkeKeys,
	hpkeNonce,
	innerPlaintext,
	keyIdOf,
	openReply,
	SealedReplyError,
	sealKeysOf,
	sealRequest,
	XWING_DRAW_BYTES,
	xwingDecapsulate,
	xwingEncapsulate,
	xwingPublicKey,
} from "./seal.ts";
import { enclaveXWingKey, keyIdsOf } from "./testing/opener.ts";
import { sealVectors } from "./testing/seal_vectors.ts";

const vectors = sealVectors() as {
	recipients: { public_key: string; key_id: string }[];
	requests: {
		name: string;
		recipients: number[];
		ephemeral_private_keys: string[];
		cek: string;
		head: {
			method: string;
			path: string;
			headers: Record<string, string>;
			ts: number;
			privacy_veil?: { report?: boolean } | boolean;
			privacy_veil_partition?: string;
			body_len: number;
		};
		head_json: string;
		body: string;
		inner: string;
		sealed: string;
	}[];
	replies: {
		name: string;
		cek: string;
		salt: string;
		base_nonce: string;
		head: { status: number; headers: Record<string, string[]> };
		frames: { data: string; nonce: string; frame: string }[];
		reply: string;
	}[];
};

const streamOf = (bytes: Bytes, chunk = bytes.length) =>
	new ReadableStream<Uint8Array>({
		start(controller) {
			for (let i = 0; i < bytes.length; i += chunk)
				controller.enqueue(bytes.slice(i, i + chunk));
			controller.close();
		},
	});

const readAll = async (stream: ReadableStream<Uint8Array>) => {
	const parts: Uint8Array[] = [];
	for await (const part of stream) parts.push(part);
	return concat(parts);
};

it("names each key by the first 8 bytes of its SHA-256", async () => {
	for (const r of vectors.recipients)
		expect(hex(await keyIdOf(unhex(r.public_key)))).toBe(r.key_id);
});

describe.each(vectors.requests)("the request vector $name", (v) => {
	const { body_len, ...head } = v.head;
	const body = unhex(v.body);

	it("writes the head and the padded inner plaintext byte for byte", () => {
		expect(body_len).toBe(body.length);
		expect(hex(headJson(head, body.length))).toBe(v.head_json);
		expect(hex(innerPlaintext(unhex(v.head_json), body))).toBe(v.inner);
	});

	it("seals byte for byte as the backend does", async () => {
		const keys = v.recipients.map((i) => ({
			publicKey: unhex(vectors.recipients[i].public_key),
			keyId: unhex(vectors.recipients[i].key_id),
		}));
		const { sealed, cek } = await sealRequest(keys, head, body, {
			cek: unhex(v.cek),
			ephemeral: v.ephemeral_private_keys.map(unhex),
		});
		expect(hex(sealed)).toBe(v.sealed);
		expect(hex(cek)).toBe(v.cek);
		expect(sealed.length % 1024).toBe((2 + 88 * keys.length) % 1024);
	});
});

describe("the head's Privacy Veil fields", () => {
	const head = {
		method: "POST",
		path: "/v1/chat/completions",
		headers: { "Content-Type": "application/json" },
		ts: 1792216730,
	};
	const text = (bytes: Bytes) => new TextDecoder().decode(bytes);

	it("go between ts and body_len, the ask first, as Go's struct orders them", () => {
		expect(
			text(
				headJson(
					{
						...head,
						privacy_veil: { report: true },
						privacy_veil_partition: "BwcHBwcHBwcHBwcHBwcHBw",
					},
					2,
				),
			),
		).toBe(
			'{"method":"POST","path":"/v1/chat/completions","headers":{"Content-Type":"application/json"},"ts":1792216730,"privacy_veil":{"report":true},"privacy_veil_partition":"BwcHBwcHBwcHBwcHBwcHBw","body_len":2}',
		);
	});

	it("are left out unset, and the partition empty, so a head without them is the bytes it was", () => {
		const bare = text(headJson(head, 2));
		expect(text(headJson({ ...head, privacy_veil_partition: "" }, 2))).toBe(
			bare,
		);
		expect(bare).not.toContain("privacy_veil");
		expect(text(headJson({ ...head, privacy_veil: true }, 2))).toContain(
			'"ts":1792216730,"privacy_veil":true,"body_len":2}',
		);
	});

	it("escape the ask's <, >, and & as Go does inside a raw message", () => {
		expect(
			text(headJson({ ...head, privacy_veil: { tool: "a<b>&c" } }, 0)),
		).toContain('"privacy_veil":{"tool":"a\\u003cb\\u003e\\u0026c"}');
	});
});

// why: MORS-10471 has a sealed message say its photos went ahead; the server reads the head in Go's field order.
it("says photos went ahead between the Veil's partition and body_len, and nothing when none did", () => {
	const head = {
		method: "POST",
		path: "/v1/chat/completions",
		headers: { "Content-Type": "application/json" },
		ts: 1792216730,
		privacy_veil_partition: "BwcHBwcHBwcHBwcHBwcHBw",
	};
	const text = (bytes: Bytes) => new TextDecoder().decode(bytes);
	expect(text(headJson({ ...head, photos: true }, 2))).toBe(
		'{"method":"POST","path":"/v1/chat/completions","headers":{"Content-Type":"application/json"},"ts":1792216730,"privacy_veil_partition":"BwcHBwcHBwcHBwcHBwcHBw","photos":true,"body_len":2}',
	);
	expect(text(headJson(head, 2))).toBe(
		'{"method":"POST","path":"/v1/chat/completions","headers":{"Content-Type":"application/json"},"ts":1792216730,"privacy_veil_partition":"BwcHBwcHBwcHBwcHBwcHBw","body_len":2}',
	);
});

describe.each(vectors.replies)("the reply vector $name", (v) => {
	it("derives each frame's nonce", async () => {
		const keys = await frameKeys(unhex(v.cek), unhex(v.salt));
		expect(hex(keys.base)).toBe(v.base_nonce);
		v.frames.forEach((f, i) => {
			expect(hex(frameNonce(keys.base, i))).toBe(f.nonce);
		});
	});

	it.each([
		1,
		7,
		1 << 20,
	])("opens to its head and body read in chunks of %i bytes", async (chunk) => {
		const reply = await openReply(
			streamOf(unhex(v.reply), chunk),
			unhex(v.cek),
		);
		expect(reply.status).toBe(v.head.status);
		for (const [name, values] of Object.entries(v.head.headers))
			expect(reply.headers.get(name)).toBe(values.join(", "));
		expect(hex(await readAll(reply.body))).toBe(
			v.frames
				.slice(1)
				.map((f) => f.data)
				.join(""),
		);
	});

	it.each([
		"the whole final frame",
		"the final frame's last byte",
	])("fails the stream without %s", async (lost) => {
		const reply = unhex(v.reply);
		const finalFrame = unhex(v.frames.at(-1)?.frame ?? "").length;
		const cut = reply.slice(
			0,
			reply.length - (lost === "the whole final frame" ? finalFrame : 1),
		);
		const read = openReply(streamOf(cut), unhex(v.cek)).then((r) =>
			readAll(r.body),
		);
		await expect(read).rejects.toBeInstanceOf(SealedReplyError);
	});

	it("refuses a reply opened under another CEK", async () => {
		const other = unhex(v.cek).map((b) => b ^ 1);
		await expect(
			openReply(streamOf(unhex(v.reply)), new Uint8Array(other)),
		).rejects.toBeInstanceOf(SealedReplyError);
	});
});

// RFC 9180's test vector for base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, and
// AES-256-GCM, from the CFRG's test-vectors.json (cfrg/draft-irtf-cfrg-hpke at b1f7cb0). It keeps
// the encryptions RFC 9180's appendix prints for each suite, numbered by `seq`: 0, 1, 2, 4, 255,
// and 256.
const hpke = JSON.parse(
	readFileSync(new URL("./testdata/hpke_vector.json", import.meta.url), "utf8"),
) as {
	info: string;
	skRm: string;
	skEm: string;
	pkRm: string;
	enc: string;
	shared_secret: string;
	key: string;
	base_nonce: string;
	exporter_secret: string;
	encryptions: {
		seq: number;
		aad: string;
		ct: string;
		nonce: string;
		pt: string;
	}[];
	exports: { exporter_context: string; L: number; exported_value: string }[];
};

describe("RFC 9180's base-mode vector for X25519, HKDF-SHA256, and AES-256-GCM", () => {
	const sender = x25519.getSharedSecret(unhex(hpke.skEm), unhex(hpke.pkRm));
	const keys = hpkeKeys(
		sender,
		unhex(hpke.enc),
		unhex(hpke.pkRm),
		unhex(hpke.info),
	);

	it("encapsulates to the ephemeral key, which the recipient's key decapsulates to the same DH", () => {
		expect(hex(x25519.getPublicKey(unhex(hpke.skEm)))).toBe(hpke.enc);
		expect(x25519.getSharedSecret(unhex(hpke.skRm), unhex(hpke.enc))).toEqual(
			sender,
		);
	});

	it("derives the key, the base nonce, and the exporter secret", () => {
		expect(hex(keys.key)).toBe(hpke.key);
		expect(hex(keys.nonce)).toBe(hpke.base_nonce);
		expect(hex(keys.exporterSecret)).toBe(hpke.exporter_secret);
	});

	it.each(
		hpke.encryptions,
	)("seals message $seq under its sequence number's nonce", async (e) => {
		const nonce = hpkeNonce(keys.nonce, e.seq);
		expect(hex(nonce)).toBe(e.nonce);
		const key = await crypto.subtle.importKey(
			"raw",
			new Uint8Array(keys.key),
			"AES-GCM",
			false,
			["encrypt"],
		);
		const ct = await crypto.subtle.encrypt(
			{ name: "AES-GCM", iv: nonce, additionalData: unhex(e.aad) },
			key,
			unhex(e.pt),
		);
		expect(hex(ct)).toBe(e.ct);
	});

	it.each(
		hpke.exports,
	)("exports $L bytes for the context '$exporter_context'", (x) => {
		expect(
			hex(hpkeExport(keys.exporterSecret, unhex(x.exporter_context), x.L)),
		).toBe(x.exported_value);
	});
});

const xwing = JSON.parse(
	readFileSync(
		new URL("./testdata/xwing_vectors.json", import.meta.url),
		"utf8",
	),
) as {
	dev_derivation: {
		xwing_seed: string;
		xwing_public_key: string;
		xwing_key_id: string;
	};
	recipients: { seed: string; public_key: string; key_id: string }[];
	requests: {
		name: string;
		recipients: number[];
		cek: string;
		head: Record<string, unknown> & { body_len: number };
		body: string;
		sealed: string;
		entries: { key_id: string; enc: string; wrapped: string }[];
	}[];
};

describe("the backend's X-Wing vectors", () => {
	it("derive each public key from its seed, and name it by the first 8 bytes of its SHA-256", async () => {
		for (const r of [
			...xwing.recipients,
			{
				seed: xwing.dev_derivation.xwing_seed,
				public_key: xwing.dev_derivation.xwing_public_key,
				key_id: xwing.dev_derivation.xwing_key_id,
			},
		]) {
			const pub = xwingPublicKey(unhex(r.seed));
			expect(hex(pub)).toBe(r.public_key);
			expect(pub).toHaveLength(1216);
			expect(hex(await keyIdOf(pub))).toBe(r.key_id);
		}
	});

	describe.each(xwing.requests)("the request $name", (v) => {
		it("lays out as version 2, one entry of kid, a 1,120-byte enc, and a 48-byte wrapped key per recipient", () => {
			const sealed = unhex(v.sealed);
			expect(sealed[0]).toBe(2);
			expect(sealed[1]).toBe(v.recipients.length);
			expect(keyIdsOf(sealed)).toEqual(
				v.recipients.map((i) => xwing.recipients[i].key_id),
			);
			const entrySize = 8 + 1120 + 48;
			expect(v.entries.map((e) => e.enc.length / 2)).toEqual(
				v.recipients.map(() => 1120),
			);
			for (const [n, e] of v.entries.entries())
				expect(
					hex(sealed.subarray(2 + n * entrySize, 2 + (n + 1) * entrySize)),
				).toBe(e.key_id + e.enc + e.wrapped);
		});

		it("opens with each key it names, to the head, body, and CEK Go sealed, and not with another", async () => {
			for (const [i, r] of xwing.recipients.entries()) {
				const opened = await enclaveXWingKey(unhex(r.seed)).open(
					unhex(v.sealed),
				);
				if (!v.recipients.includes(i)) {
					expect(opened).toBeUndefined();
					continue;
				}
				expect(opened?.head).toEqual(v.head);
				expect(hex(opened?.body ?? new Uint8Array())).toBe(v.body);
				expect(hex(opened?.cek ?? new Uint8Array())).toBe(v.cek);
			}
		});

		it("is what this seals to the same keys, in everything but the encapsulations Go drew", async () => {
			const { body_len, ...head } = v.head;
			const keys = v.recipients.map((i) => ({
				publicKey: unhex(xwing.recipients[i].public_key),
				keyId: unhex(xwing.recipients[i].key_id),
			}));
			const { sealed } = await sealRequest(
				keys,
				head as unknown as Parameters<typeof sealRequest>[1],
				unhex(v.body),
				{
					cek: unhex(v.cek),
					ephemeral: keys.map(() => new Uint8Array(XWING_DRAW_BYTES).fill(7)),
				},
			);
			expect(body_len).toBe(unhex(v.body).length);
			expect(sealed).toHaveLength(unhex(v.sealed).length);
			expect(hex(sealed.subarray(0, 2))).toBe(
				hex(unhex(v.sealed).subarray(0, 2)),
			);
			expect(keyIdsOf(sealed)).toEqual(keyIdsOf(unhex(v.sealed)));
			for (const r of v.recipients) {
				const opened = await enclaveXWingKey(
					unhex(xwing.recipients[r].seed),
				).open(sealed);
				expect(opened?.head).toEqual(v.head);
				expect(hex(opened?.cek ?? new Uint8Array())).toBe(v.cek);
			}
		});
	});

	it("encapsulates to a key so that its seed decapsulates to the same 32 bytes", () => {
		const r = xwing.recipients[0];
		const sent = xwingEncapsulate(
			unhex(r.public_key),
			new Uint8Array(XWING_DRAW_BYTES).fill(3),
		);
		expect(sent.enc).toHaveLength(1120);
		expect(sent.sharedSecret).toHaveLength(32);
		expect(hex(xwingDecapsulate(sent.enc, unhex(r.seed)))).toBe(
			hex(sent.sharedSecret),
		);
	});
});

describe("a request's version", () => {
	const head = {
		method: "POST",
		path: "/v1/chat/completions",
		headers: {},
		ts: 1792216730,
	};
	const x25519Key = async () => {
		const publicKey = x25519.getPublicKey(
			x25519.utils.randomSecretKey(),
		) as Bytes;
		return { publicKey, keyId: await keyIdOf(publicKey) };
	};
	const xwingKey = async () => {
		const seed = crypto.getRandomValues(new Uint8Array(32));
		const publicKey = xwingPublicKey(seed);
		return { seed, publicKey, keyId: await keyIdOf(publicKey) };
	};

	it("is 1 when every key is X25519, and the old enclave's key still opens it", async () => {
		const [a, b] = [await x25519Key(), await x25519Key()];
		const { sealed } = await sealRequest([a, b], head, new Uint8Array());
		expect(sealed[0]).toBe(1);
		expect(keyIdsOf(sealed)).toEqual([hex(a.keyId), hex(b.keyId)]);
	});

	it("is 2 when every key is X-Wing, with the default draws", async () => {
		const [a, b] = [await xwingKey(), await xwingKey()];
		const body = new TextEncoder().encode("{}") as Bytes;
		const { sealed, cek } = await sealRequest([a, b], head, body);
		expect(sealed[0]).toBe(2);
		for (const k of [a, b]) {
			const opened = await enclaveXWingKey(k.seed).open(sealed);
			expect(hex(opened?.cek ?? new Uint8Array())).toBe(hex(cek));
			expect(opened?.body).toEqual(body);
		}
	});

	it("is an error for keys of both kinds, as the backend's seal refuses them, and for a key of neither", async () => {
		const [a, b] = [await x25519Key(), await xwingKey()];
		await expect(sealRequest([a, b], head, new Uint8Array())).rejects.toThrow(
			/not all X25519 or all X-Wing/,
		);
		await expect(
			sealRequest(
				[{ publicKey: new Uint8Array(33), keyId: new Uint8Array(8) }],
				head,
				new Uint8Array(),
			),
		).rejects.toThrow(/neither 32 bytes nor an X-Wing key/);
	});

	it("is chosen by sealKeysOf: X-Wing when every key has its half, else X25519", async () => {
		const [a, b] = [await x25519Key(), await x25519Key()];
		const xa = await xwingKey();
		const xb = await xwingKey();
		const both = [
			{ ...a, xwing: xa },
			{ ...b, xwing: xb },
		];
		expect(sealKeysOf(both).map((k) => k.publicKey.length)).toEqual([
			1216, 1216,
		]);
		const one = [{ ...a, xwing: xa }, b];
		expect(sealKeysOf(one).map((k) => k.publicKey.length)).toEqual([32, 32]);
		expect(sealKeysOf(one)[0]).not.toHaveProperty("xwing");
	});
});
