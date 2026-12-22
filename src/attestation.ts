import { z } from "zod";
import { type Bytes, dec, fromBase64 } from "./bytes.ts";
import {
	type AttestedKey,
	checkFresh,
	type Expectation,
	keysInUserData,
	MAX_AGE_MS,
	type NitroStep,
	verifyNitroDocument,
	withXWingKey,
} from "./nitro.ts";
import { UnpinnedError } from "./pins.ts";
import { AttestationRefusal, type ProxyCheck } from "./refusal.ts";
import { keyIdOf, newestKeys } from "./seal.ts";

export interface ProxyTrustAnchors extends Omit<Expectation, "now"> {
	readonly standIns: boolean;
}

export interface ProxyKeys {
	readonly keys: readonly AttestedKey[];
	readonly expiresAt: number;
}

export class UnattestedError extends Error {
	override name = "UnattestedError";
	/** Whether an instance's document verified but names an image no pin does, which pins of a later
	 * release may. No pins lift any other refusal. */
	readonly unpinned: boolean;
	readonly check: ProxyCheck;
	/** `refusals` is why each instance was refused, in the proxy's order. */
	constructor(readonly refusals: readonly Error[]) {
		super(
			refusals.length === 0
				? "the proxy lists no attested instance"
				: `no proxy instance is attested: ${refusals.map((r) => r.message).join("; ")}`,
		);
		this.unpinned = refusals.some((r) => r instanceof UnpinnedError);
		const first = refusals[0];
		this.check =
			first === undefined
				? "no_instance"
				: first instanceof UnpinnedError
					? "doc_unpinned"
					: first instanceof AttestationRefusal
						? first.check
						: "doc_other";
	}
}

// why: the refusal stands, as nothing signs the relay's clock; only the check tells a device clock
// that runs ahead from a stale proxy, which people and alerts read apart (#1263).
export class ClockAheadError extends UnattestedError {
	override readonly check = "doc_clock_behind";
	constructor(
		stale: UnattestedError,
		readonly aheadMs: number,
	) {
		super(stale.refusals);
		this.message = `this device's clock runs ${Math.round(aheadMs / 60_000)} minutes ahead of the proxy's: ${stale.message}`;
	}
}

const STAND_IN = "proxy_attestation_stand_in";

const standIn = z.object({
	object: z.literal(STAND_IN),
	environment: z.string(),
	user_data: z.string(),
	timestamp: z.number().int(),
});

async function verifyStandIn(
	document: Bytes,
	trust: ProxyTrustAnchors,
	now: number,
): Promise<AttestedKey> {
	const read = standIn.safeParse(JSON.parse(dec.decode(document)) as unknown);
	if (!read.success)
		throw new Error("the document is neither Nitro nor a stand-in");
	if (!trust.standIns)
		throw new Error(
			"the proxy runs outside an enclave: a stand-in document, which this build refuses",
		);
	if (read.data.environment !== trust.environment)
		throw new Error(`the stand-in is for ${read.data.environment}`);
	const userData = fromBase64(read.data.user_data);
	if (!userData) throw new Error("the stand-in's user_data is not base64");
	checkFresh(read.data.timestamp, now);
	const { publicKey, xwingSha256 } = keysInUserData(
		userData,
		trust.environment,
	);
	return {
		publicKey,
		keyId: await keyIdOf(publicKey),
		issuedAt: read.data.timestamp,
		...(xwingSha256 && { xwingSha256 }),
	};
}

const isJson = (document: Bytes) => document[0] === 0x7b;

/** One instance's document, base64, checked against `trust`. `report` hears each stage of a Nitro
 * document as it passes (see NitroStep); a development stand-in has none, so it reports nothing and
 * says `standIn`. */
export async function proveInstance(
	instance: string,
	trust: ProxyTrustAnchors,
	now: number,
	report?: (step: NitroStep) => void,
): Promise<{ key: AttestedKey; standIn: boolean }> {
	const document = fromBase64(instance);
	if (!document)
		throw new AttestationRefusal(
			"doc_unreadable",
			"the document is not base64",
		);
	return isJson(document)
		? { key: await verifyStandIn(document, trust, now), standIn: true }
		: {
				key: await verifyNitroDocument(document, { ...trust, now }, report),
				standIn: false,
			};
}

export async function verifyInstances(
	instances: readonly string[],
	trust: ProxyTrustAnchors,
	now = Date.now(),
	xwingKeys: readonly string[] = [],
): Promise<ProxyKeys> {
	const results = await Promise.allSettled(
		instances.map(async (i) =>
			withXWingKey((await proveInstance(i, trust, now)).key, xwingKeys),
		),
	);
	const refusals: Error[] = [];
	const proven: AttestedKey[] = [];
	for (const r of results) {
		if (r.status === "rejected") {
			refusals.push(
				r.reason instanceof Error ? r.reason : new Error(String(r.reason)),
			);
			continue;
		}
		proven.push(r.value);
	}
	const keys = newestKeys(proven);
	if (keys.length === 0) throw new UnattestedError(refusals);
	return {
		keys,
		expiresAt: Math.min(...keys.map((k) => k.issuedAt)) + MAX_AGE_MS,
	};
}
