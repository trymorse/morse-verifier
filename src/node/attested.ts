import { randomBytes } from "node:crypto";
import { type Bytes, dec, enc, hex } from "../bytes.ts";
import { type AttestedDocument, MAX_AGE_MS } from "../nitro.ts";
import { NITRO_ROOT } from "../nitro_root.ts";
import type { Pcrs } from "../pins.ts";
import { HEADER_MORSE_RECEIPT_ID, isMorseReceiptId } from "../receipt.ts";
import {
	type HeadJson,
	HeadTooLarge,
	type InnerHead,
	MAX_KEYS,
	openReply,
	SEALED_CONTENT_TYPE,
	type SealKey,
	sealRequest,
} from "../seal.ts";
import {
	attestationReply,
	CONTENT_HEADERS,
	droppedHeader,
	NULL_BODY_STATUSES,
	plainRoute,
	sealedKeyUnknown,
	sealedStale,
	sealsRoute,
	withRelayHeaders,
} from "../sealed_routes.ts";
import type { Cert } from "../x509.ts";
import { get, json, Unfinished } from "./io.ts";
import {
	fetchSignedList,
	type SignedList,
	verifySignedList,
} from "./signed_list.ts";
import { type Release, readReleases, samePcrs } from "./source.ts";
import { checkDocument, unpublished } from "./verify.ts";

type Fetch = (
	input: string | URL | Request,
	init?: RequestInit,
) => Promise<Response>;

export type PrivacyFloor = "anon" | "private" | "tee";
export type PrivacyVeilOption = boolean | Readonly<Record<string, HeadJson>>;

const FLOOR_TIERS: readonly PrivacyFloor[] = ["anon", "private", "tee"];
const REQUEST_TIERS = ["anon", "private", "tee", "e2ee"] as const;
const FLOOR_ROUTES = [
	"/v1/chat/completions",
	"/v1/chat/compact",
	"/v1/messages",
	"/v1/responses",
	"/v1/messages/count_tokens",
] as const;
const TOKEN_COUNT_ROUTE = "/v1/messages/count_tokens";
const HEADER_PRIVACY_VEIL = "x-privacy-veil";
const E2EE_HEADERS = [
	"x-e2ee-version",
	"x-e2ee-nonce",
	"x-e2ee-timestamp",
	"x-e2ee-request-key",
	"x-client-pub-key",
	"x-model-pub-key",
	"x-signing-algo",
	"x-encryption-version",
	"x-encrypt-all-fields",
	"x-key-mode",
	"x-near-max-output-tokens",
	"ehbp-encapsulated-key",
	"x-tinfoil-model",
	"x-tinfoil-max-output-tokens",
] as const;

export interface AttestedReceiptInfo {
	readonly receiptId: string;
	readonly requestSha256: string;
	readonly responseSha256: string;
	readonly url: string;
	readonly method: string;
	readonly status: number;
}

export interface AttestedOptions {
	readonly origin?: string | undefined;
	readonly onReceipt?:
		| ((info: AttestedReceiptInfo) => void | Promise<void>)
		| undefined;
	readonly floor?: PrivacyFloor | undefined;
	readonly privacyVeil?: PrivacyVeilOption | undefined;
}

export interface SealedFetchOptions {
	readonly floor?: PrivacyFloor | undefined;
	readonly privacyVeil?: PrivacyVeilOption | undefined;
	readonly onReceipt?: AttestedOptions["onReceipt"];
}

type Check = "Attestation" | "Allowed" | "Source";

const NOTHING_SENT = "Nothing was sent.";
/** What a VerifyError says went out when a sealed try did before the check: a 421 or sealed_stale
 * refused it, and the keys for the next try didn't pass. */
const FIRST_TRY_SENT =
	"Nothing was sent but the first try, which was sealed to keys that had passed.";

/** A check refused every enclave, or could not finish, so attested() sent nothing, or nothing
 * past a first try that a 421 or sealed_stale refused. */
export class VerifyError extends Error {
	override name = "VerifyError";
	/** The check, as `npx @askmorse/verify` names it. */
	readonly step: Check;
	/** Why, without the check's name or what was sent. */
	readonly reason: string;
	readonly retryable: boolean;
	constructor(
		step: Check,
		reason: string,
		retryable: boolean,
		sent = NOTHING_SENT,
	) {
		super(
			`${step} ${retryable ? "could not finish" : "failed"}: ${reason}. ${sent}`,
		);
		this.step = step;
		this.reason = reason;
		this.retryable = retryable;
	}
}

/** What attested() reaches the world with. Tests pass their own. */
export interface Reach {
	readonly fetch: Fetch;
	readonly now: () => number;
	readonly root: Cert;
}

interface Keys {
	readonly keys: readonly SealKey[];
	readonly expiresAt: number;
}

/** Runs `run` as check `step`, so whatever stops it is a VerifyError naming that check. */
async function during<T>(step: Check, run: () => Promise<T>): Promise<T> {
	try {
		return await run();
	} catch (e) {
		if (e instanceof VerifyError) throw e;
		throw new VerifyError(
			step,
			e instanceof Error ? e.message : String(e),
			e instanceof Unfinished,
		);
	}
}

/** `work`'s result, unless `signal` aborts first, which rejects with its reason. `work` runs on
 * either way, for the other calls that share it. */
function unlessAborted<T>(work: Promise<T>, signal: AbortSignal): Promise<T> {
	return new Promise((resolve, reject) => {
		const abort = () => reject(signal.reason);
		if (signal.aborted) abort();
		else signal.addEventListener("abort", abort, { once: true });
		work
			.then(resolve, reject)
			.finally(() => signal.removeEventListener("abort", abort));
	});
}

/** Step 3 by an image's PCRs: the newest release on main that names them. A release found is kept;
 * PCRs none names read main again, at most once a minute. */
function sources(fetchFn: typeof fetch, now: () => number) {
	const found = new Map<string, Release>();
	let releases: Promise<readonly Release[]> | undefined;
	let readAt = 0;
	return async (pcrs: Pcrs): Promise<Release | undefined> => {
		const id = `${pcrs.pcr0}${pcrs.pcr1}${pcrs.pcr2}`;
		if (found.has(id)) return found.get(id);
		if (!releases || now() - readAt >= 60_000) {
			readAt = now();
			releases = readReleases(fetchFn).catch((e: unknown) => {
				releases = undefined;
				throw e;
			});
		}
		const release = (await releases).find((r) => samePcrs(r.pcrs, pcrs));
		if (release) found.set(id, release);
		return release;
	};
}

function isPlainObject(value: unknown): value is Record<string, HeadJson> {
	if (value === null || typeof value !== "object" || Array.isArray(value)) {
		return false;
	}
	const proto = Object.getPrototypeOf(value);
	return proto === Object.prototype || proto === null;
}

function isHeadJson(value: unknown): value is HeadJson {
	if (
		value === null ||
		typeof value === "boolean" ||
		typeof value === "string"
	) {
		return true;
	}
	if (typeof value === "number") return Number.isFinite(value);
	if (Array.isArray(value)) return value.every(isHeadJson);
	if (isPlainObject(value)) {
		return Object.values(value).every(isHeadJson);
	}
	return false;
}

function normalizePrivacyVeil(value: unknown): PrivacyVeilOption | undefined {
	if (value === undefined || typeof value === "boolean") return value;
	if (!isPlainObject(value) || !isHeadJson(value)) {
		throw new TypeError(
			"attested() privacyVeil must be a boolean or a plain JSON object",
		);
	}
	return JSON.parse(JSON.stringify(value)) as Readonly<
		Record<string, HeadJson>
	>;
}

function veilOn(ask: HeadJson | undefined): boolean {
	return ask === true || isPlainObject(ask);
}

function veilApplied(header: string | null): boolean {
	return header === "applied" || (header?.startsWith("applied;") ?? false);
}

function outerAuthorization(headers: Headers): string | undefined {
	const auth = headers.get("authorization");
	if (auth) return auth;
	const apiKey = headers.get("x-api-key")?.trim();
	return apiKey ? `Bearer ${apiKey}` : undefined;
}

function applyFloor(body: Bytes, floor: PrivacyFloor): Bytes {
	let parsed: unknown;
	try {
		parsed = JSON.parse(dec.decode(body));
	} catch (e) {
		throw new Error(
			`attested() floor requires a JSON object body: ${(e as Error).message}. Nothing was sent.`,
		);
	}
	if (!isPlainObject(parsed)) {
		throw new Error(
			"attested() floor requires a JSON object body. Nothing was sent.",
		);
	}
	const rawProvider = parsed.provider;
	let provider: Record<string, HeadJson>;
	if (rawProvider === undefined || rawProvider === null) {
		provider = {};
	} else if (isPlainObject(rawProvider)) {
		provider = { ...rawProvider };
	} else {
		throw new Error(
			"attested() floor requires provider to be a JSON object. Nothing was sent.",
		);
	}
	const asked = provider.min_privacy;
	const askedIdx =
		typeof asked === "string"
			? REQUEST_TIERS.indexOf(asked as (typeof REQUEST_TIERS)[number])
			: -1;
	const floorIdx = REQUEST_TIERS.indexOf(floor);
	if (askedIdx >= floorIdx) return body;
	provider.min_privacy = floor;
	return enc.encode(JSON.stringify({ ...parsed, provider }));
}

function extractPrivacyVeil(
	body: Bytes,
	force: PrivacyVeilOption | undefined,
): { ask: HeadJson | undefined; body: Bytes } {
	let ask: HeadJson | undefined;
	let nextBody = body;
	try {
		const parsed: unknown = JSON.parse(dec.decode(body));
		if (isPlainObject(parsed) && "privacy_veil" in parsed) {
			ask = parsed.privacy_veil;
			const rest = { ...parsed };
			delete rest.privacy_veil;
			nextBody = enc.encode(JSON.stringify(rest));
		}
	} catch {
		// why: non-JSON bodies pass through for the worker to refuse, matching morse-seal.
	}
	const forced = force === true || isPlainObject(force);
	if (ask === false) {
		if (forced) {
			throw new Error(
				"attested() with privacyVeil refuses a request that sets privacy_veil: false. Nothing was sent.",
			);
		}
		return { ask: false, body: nextBody };
	}
	if (ask === undefined || ask === null) {
		return { ask: forced ? force : undefined, body: nextBody };
	}
	return { ask, body: nextBody };
}

type ReceiptedFetch = (
	input: string | URL | Request,
	init?: RequestInit,
	onReceipt?: AttestedOptions["onReceipt"],
) => Promise<Response>;

function createSealedFetch(
	origin: string,
	reach: Reach,
	options: Omit<SealedFetchOptions, "onReceipt"> = {},
): ReceiptedFetch {
	const { floor } = options;
	if (floor !== undefined && !FLOOR_TIERS.includes(floor)) {
		throw new TypeError(
			`attested() floor ${String(floor)} is not one of ${FLOOR_TIERS.join(", ")}`,
		);
	}
	const privacyVeil = normalizePrivacyVeil(options.privacyVeil);
	const forceVeil = privacyVeil === true || isPlainObject(privacyVeil);
	const partition = randomBytes(16).toString("base64url");
	const { now } = reach;
	// Each fetch the checks make gets 30 s. A sealed reply streams for as long as it takes.
	const quick: typeof fetch = (input, init) =>
		reach.fetch(input, { ...init, signal: AbortSignal.timeout(30_000) });
	const sourceOf = sources(quick, now);
	const verified = new WeakSet<SealKey>();

	/** Checks 1 to 3 for each document, and the keys of those that passed, newest first. A key any
	 * refused document names is left out, though another document of it passed. */
	const verifyKeys = async (instances: readonly string[]): Promise<Keys> => {
		if (instances.length === 0)
			throw new VerifyError("Attestation", `${origin} lists no enclave`, false);
		const at = now();
		const files = await during("Allowed", () => fetchSignedList(quick));
		let list: SignedList;
		try {
			list = verifySignedList(files, at);
		} catch (e) {
			throw new VerifyError(
				"Allowed",
				`Morse's signed list ${files.name} ${(e as Error).message}`,
				false,
			);
		}
		const checked = await Promise.all(
			instances.map((instance, i) =>
				checkDocument(
					instance,
					`document ${i + 1} of ${instances.length}`,
					list,
					reach.root,
					at,
				),
			),
		);
		const refused: { step: Check; reason: string; key?: string }[] =
			checked.flatMap((c) =>
				c.doc ? [] : [{ step: c.label, reason: c.reason, key: c.publicKey }],
			);
		const docs: AttestedDocument[] = [];
		for (const { doc } of checked) {
			if (!doc) continue;
			const release = await during("Source", () => sourceOf(doc.pcrs));
			if (release) docs.push(doc);
			else
				refused.push({
					step: "Source",
					reason: `enclave ${doc.moduleId ?? hex(doc.keyId)}: ${unpublished(doc.pcrs)}`,
					key: hex(doc.publicKey),
				});
		}
		const refusedKeys = new Set(refused.map((r) => r.key));
		const newest = new Map<string, AttestedDocument>();
		for (const doc of docs) {
			const key = hex(doc.publicKey);
			const known = newest.get(key);
			if (!refusedKeys.has(key) && (!known || known.issuedAt < doc.issuedAt))
				newest.set(key, doc);
		}
		const kept = [...newest.values()]
			.sort((a, b) => b.issuedAt - a.issuedAt)
			.slice(0, MAX_KEYS);
		if (kept.length === 0) {
			const [first] = refused;
			throw new VerifyError(first.step, first.reason, false);
		}
		const keys = kept.map((d) => ({ publicKey: d.publicKey, keyId: d.keyId }));
		for (const k of keys) verified.add(k);
		return {
			keys,
			expiresAt: Math.min(...kept.map((d) => d.issuedAt)) + MAX_AGE_MS,
		};
	};

	const listed = async () => {
		const url = `${origin}/v1/attestation`;
		const got = await get(quick, url);
		if (got.status !== 200)
			throw new Unfinished(`${url} answered ${got.status}`);
		const read = attestationReply.safeParse(json(got.body));
		if (!read.success) throw new Error(`${url} is not a list of enclaves`);
		return read.data.instances;
	};

	// The keys sealed to, which only verifyKeys makes. A 421's replacement bumps the generation, so
	// an older fetch still running never puts its keys back.
	let held: Keys | undefined;
	let fetching: Promise<Keys> | undefined;
	let generation = 0;
	const keySet = (): Promise<Keys> => {
		if (held && now() <= held.expiresAt) return Promise.resolve(held);
		fetching ??= (async () => {
			const mine = generation;
			const keys = await verifyKeys(await during("Attestation", listed));
			if (generation !== mine) return held ?? keys;
			held = keys;
			return keys;
		})().finally(() => {
			fetching = undefined;
		});
		return fetching;
	};
	const replaceKeys = async (instances: readonly string[]) => {
		const mine = ++generation;
		held = undefined;
		const keys = await verifyKeys(instances);
		if (generation === mine) held = keys;
		return keys;
	};

	/** Only an enclave's offset, from a sealed sealed_stale, moves the clock `ts` is set by. */
	let offsetMs = 0;

	return async (input, init, onReceipt) => {
		const request = new Request(input, {
			...init,
			duplex: "half",
		} as RequestInit);
		const url = new URL(request.url);
		const route = `${request.method} ${url.pathname}`;
		if (url.origin !== origin)
			throw new Error(
				`attested() sends only to ${origin}, and this request is to ${url.origin}, where your API key would go. Nothing was sent.`,
			);
		// A Request drops the dispatcher undici takes, such as a proxy's, which the SDK passes from its
		// fetchOptions, so it goes on to the requests made for this call by hand.
		const dispatcher = (init as { dispatcher?: unknown } | undefined)
			?.dispatcher;
		const via = dispatcher === undefined ? {} : { dispatcher };
		const answered = (res: Response) => {
			if (res.status >= 300 && res.status < 400)
				throw new Error(
					`${origin} answered ${route} with a redirect (${res.status}), which attested() doesn't follow`,
				);
			return res;
		};

		if (plainRoute(request.method, url.pathname)) {
			const headers = new Headers();
			for (const name of ["authorization", "x-api-key", "accept"]) {
				const value = request.headers.get(name);
				if (value !== null) headers.set(name, value);
			}
			return answered(
				await reach.fetch(url, {
					method: request.method,
					headers,
					signal: request.signal,
					redirect: "manual",
					...via,
				}),
			);
		}
		if (!sealsRoute(request.method, url.pathname))
			throw new Error(
				`attested() won't send ${route}: the enclave can't seal it, so it would go out readable. Nothing was sent.`,
			);
		const isChat =
			request.method === "POST" &&
			(FLOOR_ROUTES as readonly string[]).includes(url.pathname);
		if (floor !== undefined && !isChat) {
			throw new Error(
				`attested() won't send ${route} with floor ${floor}: floor applies only to POST ${FLOOR_ROUTES.join(", ")}. Nothing was sent.`,
			);
		}
		if (forceVeil && !isChat) {
			throw new Error(
				`attested() won't send ${route} with privacyVeil: Privacy Veil applies only to POST ${FLOOR_ROUTES.join(", ")}. Nothing was sent.`,
			);
		}
		const authorization = outerAuthorization(request.headers);
		if (!authorization)
			throw new Error(
				`attested() won't send ${route} without an Authorization or x-api-key header, which the relay refuses. Nothing was sent.`,
			);
		const headers: Record<string, string> = {};
		for (const [name, value] of request.headers) {
			const content = CONTENT_HEADERS.get(name);
			if (content) headers[content] = value;
			else if (!droppedHeader(name))
				throw new Error(
					`attested() won't send the header ${name}: the enclave drops it from a seal, and beside one the relay would read it. Nothing was sent.`,
				);
		}
		const e2ee = E2EE_HEADERS.some(
			(name) => (request.headers.get(name) ?? "") !== "",
		);
		if (forceVeil && e2ee) {
			throw new Error(
				"attested() with privacyVeil refuses an E2EE request: the Privacy Veil reads only chats the enclave can read. Nothing was sent.",
			);
		}
		let body = new Uint8Array(await request.arrayBuffer()) as Bytes;
		if (floor !== undefined && !e2ee) {
			body = applyFloor(body, floor);
		}
		let veilAsk: HeadJson | undefined;
		if (isChat && !e2ee) {
			const extracted = extractPrivacyVeil(body, privacyVeil);
			veilAsk = extracted.ask;
			body = extracted.body;
		}
		const path = url.pathname + url.search;

		const { signal } = request;
		signal.throwIfAborted();
		let tried = false;
		const waitFor = async (work: Promise<Keys>) => {
			try {
				return await unlessAborted(work, signal);
			} catch (e) {
				if (!tried || !(e instanceof VerifyError)) throw e;
				throw new VerifyError(e.step, e.reason, e.retryable, FIRST_TRY_SENT);
			}
		};
		let keys = await waitFor(keySet());
		let keyRetried = false;
		let clockRetried = false;
		for (;;) {
			// Keys checked at the start of a slow fetch can be past 30 minutes at its end. They get one
			// more fetch.
			if (now() > keys.expiresAt) keys = await waitFor(keySet());
			if (now() > keys.expiresAt)
				throw new VerifyError(
					"Attestation",
					"the oldest document that passed was over 30 minutes old by the time its checks finished",
					true,
					tried ? FIRST_TRY_SENT : NOTHING_SENT,
				);
			if (!keys.keys.every((k) => verified.has(k)))
				throw new Error(
					"attested() was about to seal to a key it hadn't verified. Nothing was sent.",
				);
			const ts = Math.floor((now() + offsetMs) / 1000);
			const head: InnerHead = {
				method: request.method,
				path,
				headers,
				ts,
				...(veilAsk !== undefined ? { privacy_veil: veilAsk } : {}),
				...(veilOn(veilAsk) ? { privacy_veil_partition: partition } : {}),
			};
			const { sealed, cek } = await sealRequest(keys.keys, head, body).catch(
				(e: unknown) => {
					throw e instanceof HeadTooLarge
						? new Error(
								`attested() won't send ${route}: ${e.message}, so the enclave would refuse it as request_too_large. The head holds its method, path, query, and content headers. Nothing was sent.`,
							)
						: e;
				},
			);
			const res = answered(
				await reach.fetch(`${origin}/v1/sealed`, {
					method: "POST",
					headers: {
						Authorization: authorization,
						"Content-Type": SEALED_CONTENT_TYPE,
					},
					body: sealed,
					signal,
					redirect: "manual",
					...via,
				}),
			);
			tried = true;
			if (res.headers.get("content-type") === SEALED_CONTENT_TYPE) {
				const reply = await opened(res, cek, route, signal);
				if (reply.status === 400 && !clockRetried) {
					const refusal = sealedStale.safeParse(
						await reply
							.clone()
							.json()
							.catch(() => null),
					);
					if (refusal.success) {
						clockRetried = true;
						offsetMs = refusal.data.proxy_time * 1000 - now();
						await reply.body?.cancel();
						continue;
					}
				}
				// why: count_tokens runs inside the enclave without calling an upstream vendor, so its reply carries no X-Privacy-Veil header.
				if (
					veilOn(veilAsk) &&
					url.pathname !== TOKEN_COUNT_ROUTE &&
					reply.status < 300 &&
					!veilApplied(reply.headers.get(HEADER_PRIVACY_VEIL))
				) {
					await reply.body?.cancel();
					throw new Error(
						`the enclave answered ${route} without X-Privacy-Veil: applied, so attested() withholds its reply`,
					);
				}
				return onReceipt
					? withReceiptHook(
							reply,
							{ body, url: request.url, method: request.method },
							onReceipt,
						)
					: reply;
			}
			if (res.status < 400)
				throw new Error(
					`${origin} answered ${route} ${res.status} without sealing the reply, which only the enclave can do, so attested() refuses it`,
				);
			if (res.status === 421 && !keyRetried) {
				const refusal = sealedKeyUnknown.safeParse(
					await res
						.clone()
						.json()
						.catch(() => null),
				);
				if (refusal.success) {
					keyRetried = true;
					await res.body?.cancel();
					keys = await waitFor(replaceKeys(refusal.data.instances));
					continue;
				}
			}
			return res;
		}
	};
}

/** attested() for `origin`, reaching the world through `reach`. */
export function sealedFetch(
	origin: string,
	reach: Reach,
	options: SealedFetchOptions = {},
): Fetch {
	const send = createSealedFetch(origin, reach, options);
	const { onReceipt } = options;
	return onReceipt
		? (input, init) => send(input, init, onReceipt)
		: (input, init) => send(input, init);
}

/** The enclave's reply inside `res`, as a Response: its own status and headers, then the relay's
 * headers it doesn't set, and a body that errors if the reply ends before its final frame. A status
 * with no body is read to that frame first. */
async function opened(
	res: Response,
	cek: Bytes,
	route: string,
	signal: AbortSignal,
): Promise<Response> {
	let reply: Awaited<ReturnType<typeof openReply>>;
	try {
		if (!res.body) throw new Error("it has no body");
		reply = await openReply(res.body, cek);
		if (NULL_BODY_STATUSES.has(reply.status))
			await new Response(reply.body).arrayBuffer();
	} catch (e) {
		if (signal.aborted) throw signal.reason;
		throw new Error(
			`the enclave's sealed reply to ${route} doesn't open: ${(e as Error).message}`,
		);
	}
	return new Response(
		NULL_BODY_STATUSES.has(reply.status) ? null : reply.body,
		{
			status: reply.status,
			headers: withRelayHeaders(reply.headers, res.headers),
		},
	);
}

interface SentRequest {
	readonly body: Bytes;
	readonly url: string;
	readonly method: string;
}

function withReceiptHook(
	reply: Response,
	sent: SentRequest,
	onReceipt: NonNullable<AttestedOptions["onReceipt"]>,
): Response {
	const receiptId = reply.headers.get(HEADER_MORSE_RECEIPT_ID)?.trim();
	if (!receiptId || !isMorseReceiptId(receiptId) || !reply.body) return reply;
	const [forCaller, forHash] = reply.body.tee();
	void (async () => {
		try {
			const reqCopy = new Uint8Array(sent.body.byteLength);
			reqCopy.set(sent.body);
			const [reqDigest, resBytes] = await Promise.all([
				crypto.subtle.digest("SHA-256", reqCopy),
				new Response(forHash).arrayBuffer(),
			]);
			const resDigest = await crypto.subtle.digest("SHA-256", resBytes);
			await onReceipt({
				receiptId,
				requestSha256: hex(new Uint8Array(reqDigest)),
				responseSha256: hex(new Uint8Array(resDigest)),
				url: sent.url,
				method: sent.method,
				status: reply.status,
			});
		} catch {}
	})();
	return new Response(forCaller, {
		status: reply.status,
		headers: reply.headers,
	});
}

const MORSE_ORIGINS = [
	"https://inference.trymorse.ai",
	"https://api.morseinference.com",
] as const;
const perProcess = new Map<string, ReceiptedFetch>();

function forOrigin(
	origin: string,
	options: Omit<SealedFetchOptions, "onReceipt"> = {},
): ReceiptedFetch {
	const at = new URL(origin);
	if (at.protocol !== "https:")
		throw new TypeError(
			`attested() sends only over HTTPS, so not to ${origin}: your API key would cross the network readable`,
		);
	const privacyVeil = normalizePrivacyVeil(options.privacyVeil);
	const cacheKey = `${at.origin}\0${options.floor ?? ""}\0${JSON.stringify(privacyVeil ?? null)}`;
	const known = perProcess.get(cacheKey);
	if (known) return known;
	const send = createSealedFetch(
		at.origin,
		{
			fetch,
			now: Date.now,
			root: NITRO_ROOT,
		},
		{ floor: options.floor, privacyVeil },
	);
	perProcess.set(cacheKey, send);
	return send;
}

export function wrapWithReceiptHook(
	base: Fetch,
	onReceipt?: AttestedOptions["onReceipt"],
): Fetch {
	if (!onReceipt) return base;
	return async (input, init) => {
		const req = new Request(input, init);
		const bodyBytes = req.body
			? new Uint8Array(await req.clone().arrayBuffer())
			: new Uint8Array();
		const reply = await base(req);
		return withReceiptHook(
			reply,
			{ body: bodyBytes, url: req.url, method: req.method },
			onReceipt,
		);
	};
}

function eitherMorseOrigin(
	options: Omit<SealedFetchOptions, "onReceipt">,
	onReceipt?: AttestedOptions["onReceipt"],
): Fetch {
	return async (input, init) => {
		const origin = new URL(input instanceof Request ? input.url : input).origin;
		if (!(MORSE_ORIGINS as readonly string[]).includes(origin))
			throw new Error(
				`attested() sends only to ${MORSE_ORIGINS.join(" or ")}, and this request is to ${origin}, where your API key would go. Nothing was sent.`,
			);
		return forOrigin(origin, options)(input, init, onReceipt);
	};
}

export function attested({
	origin,
	onReceipt,
	floor,
	privacyVeil,
}: AttestedOptions = {}): Fetch {
	if (floor !== undefined && !FLOOR_TIERS.includes(floor)) {
		throw new TypeError(
			`attested() floor ${String(floor)} is not one of ${FLOOR_TIERS.join(", ")}`,
		);
	}
	const normalizedVeil = normalizePrivacyVeil(privacyVeil);
	const options: Omit<SealedFetchOptions, "onReceipt"> = {
		floor,
		privacyVeil: normalizedVeil,
	};
	if (origin === undefined) return eitherMorseOrigin(options, onReceipt);
	const send = forOrigin(origin, options);
	return onReceipt ? (input, init) => send(input, init, onReceipt) : send;
}
