import { x25519 } from "@noble/curves/ed25519.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { z } from "zod";
import {
	type Bytes,
	concat,
	enc,
	hkdfAes,
	hkdfBytes,
	hkdfInput,
} from "./bytes.ts";
import type { AttestedKey } from "./nitro.ts";

export const SEALED_CONTENT_TYPE = "application/morse-sealed";
export const MAX_KEYS = 4;
const MAX_HEAD = 8 << 10;
const VERSION = 1;
const VERSION_XWING = 2;
const PAD = 1024;
const TAG = 16;
export const CEK_INFO = enc.encode("morse-seal-v1 cek");
const REPLY_KEY_INFO = enc.encode("morse-seal-v1 reply key");
const REPLY_NONCE_INFO = enc.encode("morse-seal-v1 reply nonce");
const SALT = 32;
export const CEK_BYTES = 32;
const FRAME_HEAD = 5;

export async function keyIdOf(publicKey: Bytes): Promise<Bytes> {
	const digest = new Uint8Array(
		await crypto.subtle.digest("SHA-256", publicKey),
	);
	return digest.slice(0, 8);
}

export function newestKeys(keys: readonly AttestedKey[]): AttestedKey[] {
	const byId = new Map<string, AttestedKey>();
	for (const k of keys) {
		const id = k.keyId.join(",");
		const known = byId.get(id);
		if (!known || known.issuedAt < k.issuedAt) byId.set(id, k);
	}
	return [...byId.values()]
		.sort((a, b) => b.issuedAt - a.issuedAt)
		.slice(0, MAX_KEYS);
}

export const XWING_PUBLIC_KEY_BYTES = 1216;
export const XWING_SEED_BYTES = 32;
export const XWING_ENC_BYTES = 1120;
export const XWING_DRAW_BYTES = 64;

export interface SealKey {
	readonly publicKey: Bytes;
	readonly keyId: Bytes;
}

/** A JSON value as the head carries it. */
export type HeadJson =
	| boolean
	| number
	| string
	| null
	| readonly HeadJson[]
	| { readonly [key: string]: HeadJson };

export interface InnerHead {
	readonly method: string;
	readonly path: string;
	readonly headers: Readonly<Record<string, string>>;
	readonly ts: number;
	/** A chat's ask for the Privacy Veil, `true` or an object, carried inside the seal so the relay
	 * can't drop it. A proxy from before the Veil refuses a head that has it. Left out when unset. */
	readonly privacy_veil?: HeadJson;
	/** The chat's cache partition for the Veil: at least 16 random bytes in unpadded base64url,
	 * the same for every call of one chat. Left out when unset or empty. */
	readonly privacy_veil_partition?: string;
	readonly photos?: true;
}

export interface Draws {
	readonly cek: Bytes;
	readonly ephemeral: readonly Bytes[];
}

const i2osp2 = (n: number) => Uint8Array.of(n >> 8, n & 0xff);
const HPKE_V1 = enc.encode("HPKE-v1");
const KEM_SUITE = concat([enc.encode("KEM"), i2osp2(0x0020)]);
const HPKE_SUITE = concat([
	enc.encode("HPKE"),
	i2osp2(0x0020),
	i2osp2(0x0001),
	i2osp2(0x0002),
]);

const labeledExtract = (suite: Bytes, salt: Bytes, label: string, ikm: Bytes) =>
	extract(sha256, concat([HPKE_V1, suite, enc.encode(label), ikm]), salt);

const labeledExpand = (
	suite: Bytes,
	prk: Uint8Array,
	label: string,
	info: Bytes,
	length: number,
) =>
	expand(
		sha256,
		prk,
		concat([i2osp2(length), HPKE_V1, suite, enc.encode(label), info]),
		length,
	);

const aes = (key: Uint8Array, usage: KeyUsage) =>
	crypto.subtle.importKey("raw", new Uint8Array(key), "AES-GCM", false, [
		usage,
	]);

// why: draft-ietf-hpke-pq runs X-Wing (KEM 0x647a) as an HPKE KEM whose shared secret is its
// combiner's 32 bytes used as they are, with no ExtractAndExpand, so only the suite id differs.
const HPKE_SUITE_XWING = concat([
	enc.encode("HPKE"),
	i2osp2(0x647a),
	i2osp2(0x0001),
	i2osp2(0x0002),
]);

function schedule(
	suite: Bytes,
	shared: Uint8Array,
	info: Bytes,
): { key: Uint8Array; nonce: Uint8Array; exporterSecret: Uint8Array } {
	const empty = new Uint8Array();
	const context = concat([
		Uint8Array.of(0),
		labeledExtract(suite, empty, "psk_id_hash", empty),
		labeledExtract(suite, empty, "info_hash", info),
	]);
	const secret = labeledExtract(suite, new Uint8Array(shared), "secret", empty);
	return {
		key: labeledExpand(suite, secret, "key", context, 32),
		nonce: labeledExpand(suite, secret, "base_nonce", context, 12),
		exporterSecret: labeledExpand(suite, secret, "exp", context, 32),
	};
}

/** RFC 9180's base-mode key schedule for DHKEM(X25519): the AEAD key, its base nonce, and the
 * secret the context exports from. */
export function hpkeKeys(
	dh: Uint8Array,
	encapsulated: Bytes,
	recipient: Bytes,
	info: Bytes,
): { key: Uint8Array; nonce: Uint8Array; exporterSecret: Uint8Array } {
	const eaePrk = labeledExtract(
		KEM_SUITE,
		new Uint8Array(),
		"eae_prk",
		new Uint8Array(dh),
	);
	const shared = labeledExpand(
		KEM_SUITE,
		eaePrk,
		"shared_secret",
		concat([encapsulated, recipient]),
		32,
	);
	return schedule(HPKE_SUITE, shared, info);
}

export const hpkeKeysXWing = (sharedSecret: Uint8Array, info: Bytes) =>
	schedule(HPKE_SUITE_XWING, sharedSecret, info);

export const xwingPublicKey = (seed: Bytes): Bytes =>
	new Uint8Array(ml_kem768_x25519.getPublicKey(seed));

export const newXWingSeed = (): Bytes =>
	crypto.getRandomValues(new Uint8Array(XWING_SEED_BYTES));

export function xwingEncapsulate(
	recipient: Bytes,
	draw: Bytes,
): { enc: Bytes; sharedSecret: Bytes } {
	const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(
		recipient,
		draw,
	);
	return {
		enc: new Uint8Array(cipherText),
		sharedSecret: new Uint8Array(sharedSecret),
	};
}

export const xwingDecapsulate = (encapsulated: Bytes, seed: Bytes): Bytes =>
	new Uint8Array(ml_kem768_x25519.decapsulate(encapsulated, seed));

/** RFC 9180's Export (5.3): `length` bytes for `exporterContext` from a context's secret. */
export const hpkeExport = (
	exporterSecret: Uint8Array,
	exporterContext: Bytes,
	length: number,
): Uint8Array =>
	labeledExpand(HPKE_SUITE, exporterSecret, "sec", exporterContext, length);

/** The nonce of a context's `seq`th message (RFC 9180 5.2): the base nonce XOR `seq` as a
 * big-endian integer. `seq` is a safe integer, so only the last eight bytes can change. */
export function hpkeNonce(base: Uint8Array, seq: number): Bytes {
	const nonce = new Uint8Array(base);
	const view = new DataView(nonce.buffer);
	view.setBigUint64(4, view.getBigUint64(4) ^ BigInt(seq));
	return nonce;
}

async function hpkeSeal(
	recipient: Bytes,
	draw: Bytes,
	aad: Bytes,
	plaintext: Bytes,
): Promise<{ enc: Bytes; ct: Bytes }> {
	let encapsulated: Bytes;
	let derived: { key: Uint8Array; nonce: Uint8Array };
	if (recipient.length === XWING_PUBLIC_KEY_BYTES) {
		const sealed = xwingEncapsulate(recipient, draw);
		encapsulated = sealed.enc;
		derived = hpkeKeysXWing(sealed.sharedSecret, CEK_INFO);
	} else {
		encapsulated = new Uint8Array(x25519.getPublicKey(draw));
		derived = hpkeKeys(
			x25519.getSharedSecret(draw, recipient),
			encapsulated,
			recipient,
			CEK_INFO,
		);
	}
	const ct = await crypto.subtle.encrypt(
		{ name: "AES-GCM", iv: new Uint8Array(derived.nonce), additionalData: aad },
		await aes(derived.key, "encrypt"),
		plaintext,
	);
	return { enc: encapsulated, ct: new Uint8Array(ct) };
}

const GO_ESCAPES: Record<string, string> = {
	"<": "\\u003c",
	">": "\\u003e",
	"&": "\\u0026",
	"\u2028": "\\u2028",
	"\u2029": "\\u2029",
};

/** The head as Go's encoding/json writes the backend's `seal.Head`: its fields in the struct's
 * order, the headers by name, the Veil's two only when set, and `<`, `>`, `&`, U+2028, and U+2029
 * escaped, inside the ask's JSON too, which Go compacts as this does. */
export function headJson(head: InnerHead, bodyLength: number): Bytes {
	const headers = Object.fromEntries(
		Object.keys(head.headers)
			.sort()
			.map((name) => [name, head.headers[name]]),
	);
	return enc.encode(
		JSON.stringify({
			method: head.method,
			path: head.path,
			headers,
			ts: head.ts,
			...(head.privacy_veil !== undefined && {
				privacy_veil: head.privacy_veil,
			}),
			...(head.privacy_veil_partition && {
				privacy_veil_partition: head.privacy_veil_partition,
			}),
			...(head.photos && { photos: true }),
			body_len: bodyLength,
		}).replace(/[<>&\u2028\u2029]/g, (c) => GO_ESCAPES[c]),
	);
}

export function innerPlaintext(headBytes: Bytes, body: Bytes): Bytes {
	const unpadded = 4 + headBytes.length + body.length;
	const inner = new Uint8Array(
		unpadded + ((PAD - ((unpadded + TAG) % PAD)) % PAD),
	);
	new DataView(inner.buffer).setUint32(0, headBytes.length);
	inner.set(headBytes, 4);
	inner.set(body, 4 + headBytes.length);
	return inner;
}

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

function versionOf(keys: readonly SealKey[]): number {
	if (
		keys.some(
			(k) =>
				k.publicKey.length !== 32 &&
				k.publicKey.length !== XWING_PUBLIC_KEY_BYTES,
		)
	)
		throw new Error("a seal key is neither 32 bytes nor an X-Wing key");
	const xwing = keys.filter(
		(k) => k.publicKey.length === XWING_PUBLIC_KEY_BYTES,
	).length;
	if (xwing !== 0 && xwing !== keys.length)
		throw new Error("the keys are not all X25519 or all X-Wing");
	return xwing === 0 ? VERSION : VERSION_XWING;
}

export function sealKeysOf(
	keys: readonly (SealKey & { readonly xwing?: SealKey })[],
): SealKey[] {
	return keys.every((k) => k.xwing)
		? keys.map((k) => k.xwing as SealKey)
		: keys.map(({ publicKey, keyId }) => ({ publicKey, keyId }));
}

export async function sealRequest(
	keys: readonly SealKey[],
	head: InnerHead,
	body: Bytes,
	draws: Draws = {
		cek: random(CEK_BYTES),
		ephemeral: keys.map((k) =>
			k.publicKey.length === XWING_PUBLIC_KEY_BYTES
				? random(XWING_DRAW_BYTES)
				: (x25519.utils.randomSecretKey() as Bytes),
		),
	},
): Promise<{ sealed: Bytes; cek: Bytes }> {
	if (keys.length < 1 || keys.length > MAX_KEYS)
		throw new Error(`sealing to ${keys.length} keys, not 1 to ${MAX_KEYS}`);
	const version = versionOf(keys);
	const headBytes = headJson(head, body.length);
	if (headBytes.length > MAX_HEAD) throw new HeadTooLarge(headBytes.length);
	const entries = await Promise.all(
		keys.map(async (k, i) => {
			const { enc: encapsulated, ct } = await hpkeSeal(
				k.publicKey,
				draws.ephemeral[i],
				k.keyId,
				draws.cek,
			);
			return concat([k.keyId, encapsulated, ct]);
		}),
	);
	const aad = concat([Uint8Array.of(version, keys.length), ...entries]);
	const ct = await crypto.subtle.encrypt(
		{ name: "AES-GCM", iv: new Uint8Array(12), additionalData: aad },
		await aes(draws.cek, "encrypt"),
		innerPlaintext(headBytes, body),
	);
	return { sealed: concat([aad, new Uint8Array(ct)]), cek: draws.cek };
}

export interface FrameKeys {
	readonly key: CryptoKey;
	readonly base: Bytes;
}

export async function frameKeys(cek: Bytes, salt: Bytes): Promise<FrameKeys> {
	const ikm = await hkdfInput(cek);
	return {
		key: await hkdfAes(ikm, salt, REPLY_KEY_INFO),
		base: await hkdfBytes(ikm, salt, REPLY_NONCE_INFO, 12),
	};
}

export function frameNonce(base: Bytes, index: number): Bytes {
	const nonce = base.slice();
	const view = new DataView(nonce.buffer);
	view.setUint32(8, (view.getUint32(8) ^ index) >>> 0);
	return nonce;
}

async function openFrame(
	keys: FrameKeys,
	index: number,
	ciphertext: Bytes,
): Promise<{ data: Bytes; final: boolean }> {
	let pt: Bytes;
	try {
		pt = new Uint8Array(
			await crypto.subtle.decrypt(
				{ name: "AES-GCM", iv: frameNonce(keys.base, index) },
				keys.key,
				ciphertext,
			),
		);
	} catch {
		throw new SealedReplyError(`frame ${index} does not open`);
	}
	if (pt.length < FRAME_HEAD || pt.length % PAD !== 0 || pt[0] > 1)
		throw new SealedReplyError(`frame ${index} is malformed`);
	const length = new DataView(pt.buffer).getUint32(1);
	if (length > pt.length - FRAME_HEAD)
		throw new SealedReplyError(`frame ${index} overstates its length`);
	return {
		data: pt.slice(FRAME_HEAD, FRAME_HEAD + length),
		final: pt[0] === 1,
	};
}

export class HeadTooLarge extends Error {
	override name = "HeadTooLarge";
	constructor(length: number) {
		super(`the sealed head is ${length} bytes, over the proxy's ${MAX_HEAD}`);
	}
}

export class SealedReplyError extends Error {
	override name = "SealedReplyError";
}

/** A sealed reply whose bytes stop before its final frame: cut on its way, with every frame that
 * came opening. Any other `SealedReplyError` is a frame that doesn't open as sealed. */
export class SealedReplyCut extends SealedReplyError {
	override name = "SealedReplyCut";
}

function byteReader(stream: ReadableStream<Uint8Array>) {
	const reader = stream.getReader();
	let buffered = new Uint8Array(0) as Bytes;
	return {
		async read(n: number): Promise<Bytes | undefined> {
			while (buffered.length < n) {
				const { done, value } = await reader.read();
				if (done) return undefined;
				buffered = concat([buffered, value]);
			}
			const out = buffered.slice(0, n);
			buffered = buffered.slice(n);
			return out;
		},
		cancel: (reason?: unknown) => reader.cancel(reason),
	};
}

const replyHead = z.object({
	status: z.number().int().min(100).max(599),
	headers: z.record(z.string(), z.array(z.string())).nullable(),
});

export interface OpenedReply {
	readonly status: number;
	readonly headers: Headers;
	readonly body: ReadableStream<Uint8Array<ArrayBuffer>>;
}

async function openFirst(
	ceks: readonly Bytes[],
	salt: Bytes,
	ciphertext: Bytes,
) {
	let refused: unknown;
	for (const cek of ceks) {
		const keys = await frameKeys(cek, salt);
		try {
			return { keys, first: await openFrame(keys, 0, ciphertext) };
		} catch (e) {
			refused = e;
		}
	}
	throw refused;
}

// why: `others` are further keys the reply may be sealed under. Its first frame picks one from a
// single read of `body`, so cancelling the opened reply still reaches the source.
export async function openReply(
	body: ReadableStream<Uint8Array>,
	cek: Bytes,
	...others: Bytes[]
): Promise<OpenedReply> {
	const reader = byteReader(body);
	const salt = await reader.read(SALT);
	if (!salt) throw new SealedReplyCut("the reply ends before its salt");
	const frame = async () => {
		const size = await reader.read(4);
		const ciphertext =
			size && (await reader.read(new DataView(size.buffer).getUint32(0)));
		if (!ciphertext)
			throw new SealedReplyCut("the reply ends before its final frame");
		return ciphertext;
	};
	const { keys, first } = await openFirst(
		[cek, ...others],
		salt,
		await frame(),
	);
	let index = 1;
	const next = async () => openFrame(keys, index++, await frame());
	let head: z.infer<typeof replyHead>;
	try {
		head = replyHead.parse(JSON.parse(new TextDecoder().decode(first.data)));
	} catch {
		throw new SealedReplyError("the reply's head is not JSON");
	}
	const headers = new Headers();
	for (const [name, values] of Object.entries(head.headers ?? {}))
		for (const value of values) headers.append(name, value);
	let done = first.final;
	return {
		status: head.status,
		headers,
		body: new ReadableStream<Uint8Array<ArrayBuffer>>({
			async pull(controller) {
				while (!done) {
					const frame = await next();
					done = frame.final;
					if (frame.data.length > 0) {
						controller.enqueue(frame.data);
						if (!done) return;
					}
				}
				controller.close();
			},
			cancel: (reason) => reader.cancel(reason),
		}),
	};
}
