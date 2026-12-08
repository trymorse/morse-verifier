import {
	type Bytes,
	enc,
	equalBytes,
	fromBase64,
	hex,
	sha256Bytes,
} from "./bytes.ts";
import { type Cbor, decodeCbor, encodeCborArray } from "./cbor.ts";
import {
	checkPcrs,
	type Pcrs,
	type PinnedImage,
	UnpinnedError,
} from "./pins.ts";
import { AttestationRefusal } from "./refusal.ts";
import { keyIdOf, XWING_PUBLIC_KEY_BYTES } from "./seal.ts";
import { type Cert, importKey, P384, parseCert, verifyChain } from "./x509.ts";

export const USER_DATA_PREFIX = "morse-proxy-hpke-v1|";
// why: user_data is capped at 1,024 bytes, so v2 names the X-Wing key (1,216 bytes) by its
// SHA-256, after the X25519 key. The key itself comes in the relay's listing and is held to it.
export const USER_DATA_PREFIX_XWING = "morse-proxy-hpke-v2|";
export const MAX_AGE_MS = 30 * 60_000;
const MAX_AHEAD_MS = 5 * 60_000;
const ES384 = -35;
const KEY_BYTES = 32;

export interface AttestedKey {
	readonly publicKey: Bytes;
	readonly keyId: Bytes;
	readonly issuedAt: number;
	readonly xwingSha256?: Bytes;
	readonly xwing?: { readonly publicKey: Bytes; readonly keyId: Bytes };
}

/** What a Nitro document attests besides its key: its PCRs, its module_id, and the key its
 * public_key field names (an SPKI the enclave's TLS can end with), or null for none. */
export interface AttestedDocument extends AttestedKey {
	readonly pcrs: Pcrs;
	readonly moduleId: string | null;
	readonly tlsKey: Bytes | null;
}

export interface Expectation {
	readonly environment: string;
	readonly pins: readonly PinnedImage[];
	readonly root: Cert;
	readonly now: number;
}

/** A stage of `verifyNitroDocument` that passed, reported as it does so: the signature and its chain
 * (`chainLength` counts the leaf and its intermediates, not the root it ends at), the document's
 * age, the pinned image its PCRs name, and the key its user_data binds. A document that fails
 * reports the stages before the one that threw, so the first stage not reported is the one that
 * failed. */
export type NitroStep =
	| { step: "signed"; issuedAt: number; chainLength: number }
	| { step: "fresh"; ageMs: number }
	| { step: "build"; pin: PinnedImage; pcrs: Pcrs }
	| { step: "key"; publicKey: Bytes };

const field = (map: Cbor, key: string | number): Cbor | undefined =>
	map instanceof Map ? map.get(key) : undefined;

function bytesAt(map: Cbor, key: string | number): Bytes {
	const value = field(map, key);
	if (!(value instanceof Uint8Array))
		throw new AttestationRefusal("doc_unreadable", `${key} is not bytes`);
	return value;
}

export function keysInUserData(
	userData: Bytes,
	environment: string,
): { publicKey: Bytes; xwingSha256?: Bytes } {
	const v1 = enc.encode(`${USER_DATA_PREFIX}${environment}|`);
	if (
		userData.length === v1.length + KEY_BYTES &&
		equalBytes(userData.subarray(0, v1.length), v1)
	)
		return { publicKey: userData.slice(v1.length) };
	const v2 = enc.encode(`${USER_DATA_PREFIX_XWING}${environment}|`);
	if (
		userData.length === v2.length + 2 * KEY_BYTES &&
		equalBytes(userData.subarray(0, v2.length), v2)
	)
		return {
			publicKey: userData.slice(v2.length, v2.length + KEY_BYTES),
			xwingSha256: userData.slice(v2.length + KEY_BYTES),
		};
	throw new AttestationRefusal(
		"doc_key",
		`user_data does not name a ${environment} key: ${new TextDecoder().decode(userData.subarray(0, 40))}`,
	);
}

export const keyInUserData = (userData: Bytes, environment: string): Bytes =>
	keysInUserData(userData, environment).publicKey;

export async function withXWingKey(
	key: AttestedKey,
	listed: readonly string[],
): Promise<AttestedKey> {
	const { xwingSha256 } = key;
	if (!xwingSha256) return key;
	for (const text of listed) {
		const publicKey = fromBase64(text);
		if (
			publicKey?.length !== XWING_PUBLIC_KEY_BYTES ||
			!equalBytes(await sha256Bytes(publicKey), xwingSha256)
		)
			continue;
		return { ...key, xwing: { publicKey, keyId: await keyIdOf(publicKey) } };
	}
	return key;
}

export function checkFresh(issuedAt: number, now: number) {
	if (now - issuedAt > MAX_AGE_MS)
		throw new AttestationRefusal(
			"doc_stale",
			`the document is ${Math.round((now - issuedAt) / 60_000)} minutes old`,
		);
	if (issuedAt - now > MAX_AHEAD_MS)
		throw new AttestationRefusal(
			"doc_clock_ahead",
			`the document is ${Math.round((issuedAt - now) / 60_000)} minutes ahead of this device's clock`,
		);
}

export interface AttestedReceiptKey {
	readonly issuedAt: number;
	readonly pcrs: Pcrs;
	readonly moduleId: string | null;
}

interface VerifiedNitroEnvelope {
	readonly payload: Cbor;
	readonly issuedAt: number;
	readonly pcrs: Pcrs;
}

async function verifyNitroEnvelope(
	document: Bytes,
	expect: {
		readonly environment: string;
		readonly root: Cert;
		readonly pins: readonly PinnedImage[];
		readonly now?: number;
	},
	options?: {
		readonly checkFreshness?: boolean;
		readonly report?: (step: NitroStep) => void;
	},
): Promise<VerifiedNitroEnvelope> {
	let sign1 = decodeCbor(document);
	if (
		!Array.isArray(sign1) &&
		sign1 !== null &&
		typeof sign1 === "object" &&
		"tag" in sign1 &&
		sign1.tag === 18
	)
		sign1 = sign1.value;
	if (!Array.isArray(sign1) || sign1.length !== 4)
		throw new AttestationRefusal(
			"doc_unreadable",
			"the document is not a COSE_Sign1",
		);
	const [protectedHeader, , payloadBytes, signature] = sign1 as Cbor[];
	if (
		!(protectedHeader instanceof Uint8Array) ||
		!(payloadBytes instanceof Uint8Array) ||
		!(signature instanceof Uint8Array)
	)
		throw new AttestationRefusal(
			"doc_unreadable",
			"the COSE_Sign1 is malformed",
		);
	if (field(decodeCbor(protectedHeader), 1) !== ES384)
		throw new AttestationRefusal(
			"doc_unreadable",
			"the document is not signed with ES384",
		);
	const payload = decodeCbor(payloadBytes);
	if (field(payload, "digest") !== "SHA384")
		throw new AttestationRefusal(
			"doc_unreadable",
			"the document's digest is not SHA384",
		);
	const issuedAt = field(payload, "timestamp");
	if (typeof issuedAt !== "number")
		throw new AttestationRefusal(
			"doc_unreadable",
			"the document has no timestamp",
		);

	const leaf = parseCert(bytesAt(payload, "certificate"));
	const bundle = field(payload, "cabundle");
	if (
		!Array.isArray(bundle) ||
		bundle.length === 0 ||
		!bundle.every((c) => c instanceof Uint8Array)
	)
		throw new AttestationRefusal(
			"doc_unreadable",
			"the document's cabundle is not a list of certificates",
		);
	if (leaf.ca || leaf.curve !== P384)
		throw new AttestationRefusal(
			"doc_unreadable",
			"the signing certificate is not a P-384 leaf",
		);
	const intermediates = (bundle as Bytes[]).slice(1).reverse().map(parseCert);
	try {
		await verifyChain(
			[leaf, ...intermediates],
			expect.root,
			new Date(issuedAt),
		);
	} catch (e) {
		throw new AttestationRefusal(
			"doc_chain",
			e instanceof Error ? e.message : String(e),
		);
	}
	const signed = await crypto.subtle.verify(
		{ name: "ECDSA", hash: "SHA-384" },
		await importKey(leaf, "SHA-384"),
		signature,
		encodeCborArray([
			"Signature1",
			protectedHeader,
			new Uint8Array(),
			payloadBytes,
		]),
	);
	if (!signed)
		throw new AttestationRefusal(
			"doc_signature",
			"the document's signature does not verify",
		);
	options?.report?.({
		step: "signed",
		issuedAt,
		chainLength: intermediates.length + 1,
	});

	if (options?.checkFreshness !== false && expect.now !== undefined) {
		checkFresh(issuedAt, expect.now);
		options?.report?.({ step: "fresh", ageMs: expect.now - issuedAt });
	}

	const pcrs = field(payload, "pcrs");
	const pcr = (n: number) => hex(bytesAt(pcrs ?? null, n));
	const pcrsOf = { pcr0: pcr(0), pcr1: pcr(1), pcr2: pcr(2) };
	let pin: PinnedImage;
	try {
		pin = checkPcrs(expect.pins, expect.environment, pcrsOf);
	} catch (e) {
		throw e instanceof UnpinnedError
			? e
			: new AttestationRefusal(
					"doc_image",
					e instanceof Error ? e.message : String(e),
				);
	}
	options?.report?.({ step: "build", pin, pcrs: pcrsOf });
	return { payload, issuedAt, pcrs: pcrsOf };
}

export async function verifyNitroReceiptKeyDocument(
	document: Bytes,
	expectedNonce: Bytes,
	expect: {
		readonly environment: string;
		readonly root: Cert;
		readonly pins: readonly PinnedImage[];
		readonly now?: number;
	},
	options?: { readonly checkFreshness?: boolean },
): Promise<AttestedReceiptKey> {
	const { payload, issuedAt, pcrs } = await verifyNitroEnvelope(
		document,
		expect,
		options,
	);
	const nonce = field(payload, "nonce");
	if (
		!(nonce instanceof Uint8Array) ||
		nonce.length !== expectedNonce.length ||
		nonce.some((b, i) => b !== expectedNonce[i])
	) {
		throw new AttestationRefusal(
			"doc_unreadable",
			"attestation nonce does not bind receipt public key",
		);
	}
	const moduleId = field(payload, "module_id");
	return {
		issuedAt,
		pcrs,
		moduleId: typeof moduleId === "string" ? moduleId : null,
	};
}

export async function verifyNitroDocument(
	document: Bytes,
	expect: Expectation,
	report?: (step: NitroStep) => void,
): Promise<AttestedDocument> {
	const { payload, issuedAt, pcrs } = await verifyNitroEnvelope(
		document,
		expect,
		{ checkFreshness: true, ...(report && { report }) },
	);
	const { publicKey, xwingSha256 } = keysInUserData(
		bytesAt(payload, "user_data"),
		expect.environment,
	);
	report?.({ step: "key", publicKey });
	const moduleId = field(payload, "module_id");
	const tlsKey = field(payload, "public_key");
	return {
		publicKey,
		keyId: await keyIdOf(publicKey),
		issuedAt,
		...(xwingSha256 && { xwingSha256 }),
		pcrs,
		moduleId: typeof moduleId === "string" ? moduleId : null,
		tlsKey: tlsKey instanceof Uint8Array ? tlsKey : null,
	};
}
