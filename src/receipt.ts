import { type Bytes, concat, fromBase64, hex } from "./bytes.ts";
import { checkFresh, verifyNitroReceiptKeyDocument } from "./nitro.ts";
import { NITRO_ROOT } from "./nitro_root.ts";
import type { PinnedImage } from "./pins.ts";
import type { Cert } from "./x509.ts";

export const MORSE_RECEIPT_VERSION = 1;
export const MORSE_RECEIPT_ID_PREFIX = "mrcpt_";
export const KEY_BINDING_PREFIX = "morse-receipt-key-v1|";
export const SIGNING_DOMAIN = "morse-receipt/1\x00";
export const HEADER_MORSE_RECEIPT_ID = "X-Morse-Receipt-Id";
export const HEADER_MORSE_RECEIPT_NONCE = "X-Morse-Receipt-Nonce";

const RECEIPT_ID_RE = /^mrcpt_[0-9a-f]{32}$/;
const UTF8 = new TextEncoder();

export interface MorseReceiptPayload {
	readonly version: number;
	readonly receipt_id: string;
	readonly key_id: string;
	readonly issued_at: number;
	readonly environment: string;
	readonly enclave: {
		readonly pcr0?: string;
		readonly routes_sha256?: string;
		readonly vendor_pins_sequence?: number;
		readonly vendor_pins_sha256?: string;
	};
	readonly request: {
		readonly dialect: string;
		readonly method: string;
		readonly path: string;
		readonly body_sha256: string;
		readonly nonce?: string;
		readonly transport: string;
	};
	readonly route: {
		readonly model: string;
		readonly tier: string;
		readonly provider?: string;
		readonly endpoint: string;
		readonly retention?: string;
		readonly framing: string;
	};
	readonly privacy_veil: {
		readonly applied: boolean;
		readonly entities_masked: number;
	};
	readonly upstream?: {
		readonly attester?: string;
		readonly transport: string;
		readonly tls_spki_sha256?: string;
		readonly vendor_receipt_id?: string;
		readonly session_id?: string;
	};
	readonly response: {
		readonly status: number;
		readonly stream: boolean;
		readonly body_sha256: string;
		readonly finish_reason?: string;
		readonly usage?: {
			readonly prompt_tokens: number;
			readonly completion_tokens: number;
			readonly reasoning_tokens?: number;
		};
	};
	readonly signature: string;
}

export interface MorseReceiptKeyAttestation {
	readonly key_id: string;
	readonly public_key: string;
	readonly document: string;
}

export interface MorseReceiptBundle {
	readonly receipt: MorseReceiptPayload;
	readonly key_attestation: MorseReceiptKeyAttestation;
	readonly enclave_statement?: unknown;
}

export interface MorseReceiptExpected {
	readonly receiptId?: string;
	readonly requestSha256?: string;
	readonly responseSha256?: string;
	readonly nonce?: string;
}

export interface VerifiedMorseReceiptKey {
	readonly keyId: string;
	readonly publicKey: Bytes;
	readonly pcr0: string | null;
	readonly issuedAtMs: number;
	readonly standIn: boolean;
}

export interface VerifiedMorseReceiptBundle {
	readonly receipt: MorseReceiptPayload;
	readonly key: VerifiedMorseReceiptKey;
}

export class MorseReceiptError extends Error {
	override name = "MorseReceiptError";
	readonly code: string;
	constructor(code: string, message: string) {
		super(message);
		this.code = code;
	}
}

export function isMorseReceiptId(id: string): boolean {
	return RECEIPT_ID_RE.test(id);
}

export function canonicalJson(value: unknown): string {
	if (value === null || typeof value !== "object") return JSON.stringify(value);
	if (Array.isArray(value)) {
		return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
	}
	const obj = value as Record<string, unknown>;
	const keys = Object.keys(obj)
		.filter((k) => obj[k] !== undefined)
		.sort();
	return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

async function sha256(bytes: Bytes): Promise<Bytes> {
	const copy = new Uint8Array(bytes.byteLength);
	copy.set(bytes);
	return new Uint8Array(await crypto.subtle.digest("SHA-256", copy));
}

export async function receiptKeyId(publicKey: Bytes): Promise<string> {
	if (publicKey.length !== 32) {
		throw new MorseReceiptError(
			"invalid_public_key",
			"Ed25519 public key must be 32 bytes",
		);
	}
	const sum = await sha256(publicKey);
	return hex(sum.subarray(0, 8));
}

export async function keyBindingNonce(
	environment: string,
	publicKey: Bytes,
): Promise<Bytes> {
	if (!environment) {
		throw new MorseReceiptError(
			"environment_mismatch",
			"environment must be non-empty",
		);
	}
	if (publicKey.length !== 32) {
		throw new MorseReceiptError(
			"invalid_public_key",
			"Ed25519 public key must be 32 bytes",
		);
	}
	return sha256(
		concat([UTF8.encode(`${KEY_BINDING_PREFIX}${environment}|`), publicKey]),
	);
}

export async function verifyMorseReceipt(
	raw: string | MorseReceiptPayload,
	publicKey: Bytes | string,
	expected?: MorseReceiptExpected,
): Promise<MorseReceiptPayload> {
	const pubBytes =
		typeof publicKey === "string" ? fromBase64(publicKey) : publicKey;
	if (!pubBytes || pubBytes.length !== 32) {
		throw new MorseReceiptError(
			"invalid_public_key",
			"Ed25519 public key must be 32 bytes",
		);
	}
	const signed = receiptObject(raw);
	await checkReceiptSignature(signed, pubBytes);
	// why: the signature covers every field, and the ones this reads before trusting it are checked below.
	const receipt = signed as MorseReceiptPayload;
	if (receipt.version !== MORSE_RECEIPT_VERSION) {
		throw new MorseReceiptError(
			"unsupported_version",
			`unsupported receipt version: ${String(receipt.version)}`,
		);
	}
	if (
		typeof receipt.receipt_id !== "string" ||
		!isMorseReceiptId(receipt.receipt_id)
	) {
		throw new MorseReceiptError(
			"invalid_receipt_id",
			`invalid receipt_id: ${String(receipt.receipt_id)}`,
		);
	}
	const wantKeyId = await receiptKeyId(pubBytes);
	if (receipt.key_id !== wantKeyId) {
		throw new MorseReceiptError(
			"key_id_mismatch",
			`receipt key_id ${receipt.key_id} does not match public key ${wantKeyId}`,
		);
	}
	checkExpected(receipt, expected);
	return receipt;
}

function receiptObject(raw: string | MorseReceiptPayload): object {
	let parsed: unknown = raw;
	if (typeof raw === "string") {
		try {
			parsed = JSON.parse(raw);
		} catch (e) {
			throw new MorseReceiptError(
				"invalid_payload",
				`invalid receipt JSON: ${e instanceof Error ? e.message : String(e)}`,
			);
		}
	}
	if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
		throw new MorseReceiptError(
			"invalid_payload",
			"receipt must be a JSON object",
		);
	}
	return parsed;
}

async function checkReceiptSignature(
	signed: object,
	pubBytes: Bytes,
): Promise<void> {
	const { signature, ...unsigned }: { readonly signature?: unknown } = signed;
	if (typeof signature !== "string" || signature.length === 0) {
		throw new MorseReceiptError(
			"missing_signature",
			"receipt is missing signature",
		);
	}
	const sigBytes = fromBase64(signature);
	if (!sigBytes) {
		throw new MorseReceiptError(
			"invalid_signature",
			"receipt signature is not valid base64",
		);
	}
	if (sigBytes.length !== 64) {
		throw new MorseReceiptError(
			"invalid_signature",
			"Ed25519 signature must be 64 bytes",
		);
	}
	const signingInput = concat([
		UTF8.encode(SIGNING_DOMAIN),
		UTF8.encode(canonicalJson(unsigned)),
	]);

	const pubCopy = new Uint8Array(pubBytes.byteLength);
	pubCopy.set(pubBytes);
	const sigCopy = new Uint8Array(sigBytes.byteLength);
	sigCopy.set(sigBytes);
	const inputCopy = new Uint8Array(signingInput.byteLength);
	inputCopy.set(signingInput);

	const key = await crypto.subtle.importKey(
		"raw",
		pubCopy,
		{ name: "Ed25519" },
		false,
		["verify"],
	);
	const valid = await crypto.subtle.verify("Ed25519", key, sigCopy, inputCopy);
	if (!valid) {
		throw new MorseReceiptError(
			"invalid_signature",
			"Ed25519 signature does not verify",
		);
	}
}

function checkExpected(
	receipt: MorseReceiptPayload,
	expected: MorseReceiptExpected | undefined,
): void {
	if (expected?.receiptId && receipt.receipt_id !== expected.receiptId) {
		throw new MorseReceiptError(
			"receipt_id_mismatch",
			`receipt_id ${receipt.receipt_id} does not match expected ${expected.receiptId}`,
		);
	}
	if (
		expected?.requestSha256 &&
		receipt.request?.body_sha256 !== expected.requestSha256
	) {
		throw new MorseReceiptError(
			"request_hash_mismatch",
			`request body_sha256 ${receipt.request?.body_sha256} does not match expected ${expected.requestSha256}`,
		);
	}
	if (
		expected?.responseSha256 &&
		receipt.response?.body_sha256 !== expected.responseSha256
	) {
		throw new MorseReceiptError(
			"response_hash_mismatch",
			`response body_sha256 ${receipt.response?.body_sha256} does not match expected ${expected.responseSha256}`,
		);
	}
	if (expected?.nonce && receipt.request?.nonce !== expected.nonce) {
		throw new MorseReceiptError(
			"request_nonce_mismatch",
			`request nonce ${receipt.request?.nonce ?? ""} does not match expected ${expected.nonce}`,
		);
	}
}

interface ReceiptKeyOptions {
	readonly environment: string;
	readonly root?: Cert;
	readonly pins?: readonly PinnedImage[];
	readonly allowStandIn?: boolean;
	readonly nowMs?: number;
	readonly checkFreshness?: boolean;
}

interface BoundKey {
	readonly keyId: string;
	readonly publicKey: Bytes;
	readonly nonce: Bytes;
}

export async function verifyMorseReceiptKey(
	ka: MorseReceiptKeyAttestation,
	options: ReceiptKeyOptions,
): Promise<VerifiedMorseReceiptKey> {
	const pubBytes = fromBase64(ka.public_key);
	if (!pubBytes || pubBytes.length !== 32) {
		throw new MorseReceiptError(
			"invalid_public_key",
			"key_attestation.public_key is not valid base64",
		);
	}
	const wantKeyId = await receiptKeyId(pubBytes);
	if (ka.key_id !== wantKeyId) {
		throw new MorseReceiptError(
			"key_id_mismatch",
			`key_attestation.key_id ${ka.key_id} does not match public key ${wantKeyId}`,
		);
	}
	const docBytes = fromBase64(ka.document);
	if (!docBytes || docBytes.length === 0) {
		throw new MorseReceiptError(
			"invalid_attestation",
			"key_attestation.document is not valid base64",
		);
	}
	const bound: BoundKey = {
		keyId: wantKeyId,
		publicKey: pubBytes,
		nonce: await keyBindingNonce(options.environment, pubBytes),
	};
	// why: a stand-in document is JSON, so it starts with `{`; a Nitro document is CBOR.
	return docBytes[0] === 0x7b
		? standInKey(docBytes, bound, options)
		: nitroKey(docBytes, bound, options);
}

function standInKey(
	docBytes: Bytes,
	bound: BoundKey,
	options: ReceiptKeyOptions,
): VerifiedMorseReceiptKey {
	if (!options.allowStandIn) {
		throw new MorseReceiptError(
			"invalid_attestation",
			"stand-in key attestation refused",
		);
	}
	const doc = standInDocument(docBytes, options.environment);
	const gotNonce = fromBase64(doc.nonce);
	if (
		!gotNonce ||
		gotNonce.length !== bound.nonce.length ||
		gotNonce.some((b, i) => b !== bound.nonce[i])
	) {
		throw new MorseReceiptError(
			"nonce_mismatch",
			"stand-in attestation nonce does not bind receipt public key",
		);
	}
	if (options.checkFreshness && options.nowMs !== undefined) {
		checkFresh(doc.timestamp, options.nowMs);
	}
	return {
		keyId: bound.keyId,
		publicKey: bound.publicKey,
		pcr0: null,
		issuedAtMs: doc.timestamp,
		standIn: true,
	};
}

function standInDocument(
	docBytes: Bytes,
	environment: string,
): { readonly nonce: string; readonly timestamp: number } {
	let parsed: Record<string, unknown>;
	try {
		parsed = JSON.parse(new TextDecoder().decode(docBytes)) as Record<
			string,
			unknown
		>;
	} catch (e) {
		throw new MorseReceiptError(
			"invalid_attestation",
			`invalid stand-in JSON: ${e instanceof Error ? e.message : String(e)}`,
		);
	}
	if (parsed.object !== "proxy_attestation_stand_in") {
		throw new MorseReceiptError(
			"invalid_attestation",
			"not a stand-in attestation document",
		);
	}
	if (parsed.environment !== environment) {
		throw new MorseReceiptError(
			"environment_mismatch",
			`stand-in environment ${String(parsed.environment)} does not match ${environment}`,
		);
	}
	if (typeof parsed.nonce !== "string") {
		throw new MorseReceiptError(
			"nonce_mismatch",
			"stand-in attestation is missing nonce",
		);
	}
	return {
		nonce: parsed.nonce,
		timestamp: typeof parsed.timestamp === "number" ? parsed.timestamp : 0,
	};
}

async function nitroKey(
	docBytes: Bytes,
	bound: BoundKey,
	options: ReceiptKeyOptions,
): Promise<VerifiedMorseReceiptKey> {
	if (!options.pins || options.pins.length === 0) {
		throw new MorseReceiptError(
			"missing_pins",
			"enclave PCR pins are required to verify a Nitro key attestation",
		);
	}
	const attested = await verifyNitroReceiptKeyDocument(
		docBytes,
		bound.nonce,
		{
			environment: options.environment,
			root: options.root ?? NITRO_ROOT,
			pins: options.pins,
			...(options.nowMs !== undefined && { now: options.nowMs }),
		},
		{ checkFreshness: options.checkFreshness ?? false },
	);
	return {
		keyId: bound.keyId,
		publicKey: bound.publicKey,
		pcr0: attested.pcrs.pcr0,
		issuedAtMs: attested.issuedAt,
		standIn: false,
	};
}

export async function verifyMorseReceiptBundle(
	raw: string | MorseReceiptBundle,
	options?: {
		readonly environment?: string;
		readonly root?: Cert;
		readonly pins?: readonly PinnedImage[];
		readonly allowStandIn?: boolean;
		readonly nowMs?: number;
		readonly checkFreshness?: boolean;
		readonly expected?: MorseReceiptExpected;
	},
): Promise<VerifiedMorseReceiptBundle> {
	let bundle: MorseReceiptBundle;
	if (typeof raw === "string") {
		try {
			bundle = JSON.parse(raw) as MorseReceiptBundle;
		} catch (e) {
			throw new MorseReceiptError(
				"invalid_payload",
				`invalid bundle JSON: ${e instanceof Error ? e.message : String(e)}`,
			);
		}
	} else {
		bundle = raw;
	}
	if (
		!bundle ||
		typeof bundle !== "object" ||
		!bundle.receipt ||
		!bundle.key_attestation
	) {
		throw new MorseReceiptError(
			"invalid_payload",
			"bundle must contain receipt and key_attestation",
		);
	}
	const env = options?.environment ?? "prod";
	const key = await verifyMorseReceiptKey(bundle.key_attestation, {
		...options,
		environment: env,
	});
	const receipt = await verifyMorseReceipt(
		bundle.receipt,
		key.publicKey,
		options?.expected,
	);
	if (receipt.environment !== env) {
		throw new MorseReceiptError(
			"environment_mismatch",
			`receipt environment ${receipt.environment} does not match ${env}`,
		);
	}
	if (key.pcr0 && receipt.enclave?.pcr0 && receipt.enclave.pcr0 !== key.pcr0) {
		throw new MorseReceiptError(
			"pcr0_mismatch",
			`receipt pcr0 ${receipt.enclave.pcr0} does not match attestation ${key.pcr0}`,
		);
	}
	return { receipt, key };
}
