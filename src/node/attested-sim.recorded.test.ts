// test-kind: Recorded data and cross-app parity checks
import { readFileSync } from "node:fs";
import { afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { z } from "zod";
import { dec, hex, toBase64 } from "../bytes.ts";
import type { Pcrs } from "../pins.ts";
import { keyIdOf } from "../seal.ts";
import { type DocumentOptions, forgeNitro } from "../testing/forge.ts";
import { enclaveKey, type Opened } from "../testing/opener.ts";
import { type RelayOptions, startRelay } from "../testing/relay.ts";
import * as w from "../testing/world.ts";
import * as att from "./attested.ts";
import { exec, timedOut } from "./io.ts";
import { ENCLAVE_UPLOAD_PACK } from "./source.ts";

const MIN = 60_000;
const SDK = {
	Authorization: "Bearer sk_test",
	Accept: "application/json",
	"User-Agent": "OpenAI/JS 7.53.0",
	"X-Stainless-Lang": "js",
	"X-Stainless-Package-Version": "7.53.0",
	"OpenAI-Organization": "org-test",
};
const JHDR = { ...SDK, "Content-Type": "application/json" };
const CHAT = '{"model":"m","messages":[{"role":"user","content":"hi"}]}';
const cInit: RequestInit = { method: "POST", headers: JHDR, body: CHAT };
const AB48 = "ab".repeat(48);
const UNLISTED: Pcrs = { pcr0: AB48, pcr1: AB48, pcr2: AB48 };
const zS = z.string();
const URL_TABLE = z.object({
	origin: zS,
	cases: z.array(
		z.object({ method: zS, url: zS, sends: zS, path: zS.optional() }),
	),
});
const eq = (a: unknown, b: unknown, m?: string) => expect(a, m).toEqual(b);
const is = (a: unknown, b: unknown, m?: string) => expect(a, m).toBe(b);
const has = (a: unknown, b: object) => expect(a).toMatchObject(b);
let forge: Awaited<ReturnType<typeof forgeNitro>>;
let clock = w.NOW;
const relays: { close: () => Promise<void> }[] = [];
beforeAll(async () => {
	forge = await forgeNitro(new Date(w.NOW));
});
beforeEach(() => {
	clock = w.NOW;
});
afterEach(async () => {
	vi.unstubAllEnvs();
	await Promise.all(relays.splice(0).map((r) => r.close()));
});
function mkEnc() {
	const key = enclaveKey();
	const doc = async (o: Partial<DocumentOptions> = {}) => {
		const d = {
			timestamp: clock - MIN,
			publicKey: key.publicKey,
			environment: "prod" as const,
			pcrs: w.LIVE,
			...o,
		};
		return toBase64(await forge.document(d));
	};
	return { ...key, doc, keyId: async () => hex(await keyIdOf(key.publicKey)) };
}
type Enc = ReturnType<typeof mkEnc>;
const withDisp = (base: RequestInit, dispatcher: unknown): RequestInit =>
	Object.assign({}, base, { dispatcher });
function stripDisp(i: RequestInit | undefined): RequestInit {
	const o: RequestInit = {};
	if (i?.method !== undefined) o.method = i.method;
	if (i?.headers !== undefined) o.headers = i.headers;
	if (i?.body !== undefined) o.body = i.body;
	if (i?.signal !== undefined) o.signal = i.signal;
	if (i?.redirect !== undefined) o.redirect = i.redirect;
	return o;
}
type SetupOpts = Partial<RelayOptions> & {
	live?: Enc[];
	world?: w.World;
	github?: (url: string) => void | Promise<void>;
	origin?: string;
	options?: att.SealedFetchOptions;
};
async function setup(o: SetupOpts = {}) {
	const live = o.live ?? [mkEnc()];
	const listed = () => Promise.all(live.map((e) => e.doc()));
	const relay = await startRelay({ enclaves: () => live, listed, ...o });
	relays.push(relay);
	const world = w.fake(o.world);
	const sent: { url: string; headers: Headers; dispatcher?: unknown }[] = [];
	const origin = o.origin ?? relay.origin;
	const onFetch: typeof fetch = async (input, init) => {
		const url = String(input).replace(origin, relay.origin);
		if (!url.startsWith(relay.origin)) {
			await o.github?.(url);
			return world.options.fetch(input, init);
		}
		const d = init && "dispatcher" in init ? init.dispatcher : undefined;
		sent.push({ url, headers: new Headers(init?.headers), dispatcher: d });
		return fetch(url, stripDisp(init));
	};
	const send = att.sealedFetch(
		origin,
		{ fetch: onFetch, now: () => clock, root: forge.root },
		o.options,
	);
	const routes = () => relay.calls.map((c) => `${c.method} ${c.path}`);
	const sealed = () => relay.calls.filter((c) => c.path === "/v1/sealed");
	const listings = () =>
		routes().filter((r) => r === "GET /v1/attestation").length;
	const chat = (init: RequestInit = cInit, p = "/v1/chat/completions") =>
		send(`${relay.origin}${p}`, init);
	return {
		at: relay.origin,
		send,
		chat,
		relay,
		world,
		sent,
		routes,
		sealed,
		listings,
		live,
	};
}
function deferred() {
	let resolve = () => {};
	const promise = new Promise<void>((r) => {
		resolve = r;
	});
	return { promise, resolve };
}
const f = (e: unknown) => (e instanceof Error ? e : new Error(String(e)));
const fail = (p: Promise<unknown>) =>
	p.then(() => {
		throw new Error("expected failure");
	}, f);
const failMsg = async (p: Promise<unknown>) => (await fail(p)).message;
const jRep = (status: number, chunk: string) => ({
	status,
	headers: { "Content-Type": ["application/json"] },
	chunks: [chunk],
});
const staleNear =
	(target: () => number, rep: () => number = target) =>
	(o: Opened) => {
		if (Math.abs(o.head.ts - target()) <= 120) return jRep(200, "{}");
		const e = {
			error: { code: "sealed_stale", message: "stale" },
			proxy_time: rep(),
		};
		return jRep(400, JSON.stringify(e));
	};
it("captures stdout, stderr, exit code, and kills timed-out subprocess trees", async () => {
	const sc =
		"process.stdout.write('out'); console.error('err'); process.exit(3)";
	const out = await exec(process.execPath, ["-e", sc]);
	eq(out, { code: 3, stdout: "out", tail: "err" });
	const cmd =
		"require('node:child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 3000)'], { stdio: 'inherit' }); setTimeout(() => {}, 3000)";
	const p = exec(process.execPath, ["-e", cmd], { timeoutMs: 200 });
	is(
		timedOut(
			await p.then(
				() => undefined,
				(e: unknown) => e,
			),
		),
		true,
	);
});
it("seals JSON and FormData uploads and strips SDK headers", async () => {
	const s = await setup();
	const headers = { ...JHDR, "Content-Length": String(CHAT.length) };
	const p1 = "/v1/chat/completions?trace=1";
	const res = await s.chat({ ...cInit, headers }, p1);
	is(res.status, 200);
	eq(await res.json(), { ok: true });
	is(res.headers.get("x-request-id"), "req_relay");
	const [first] = s.sealed();
	eq(first?.keyIds, [await s.live[0]?.keyId()]);
	eq(first?.opened?.head, {
		method: "POST",
		path: p1,
		headers: { "Content-Type": "application/json" },
		ts: w.NOW / 1000,
		body_len: CHAT.length,
	});
	is(dec.decode(first?.opened?.body), CHAT);
	const sentH = Object.fromEntries(s.sent.at(-1)?.headers ?? []);
	eq(sentH, {
		authorization: "Bearer sk_test",
		"content-type": "application/morse-sealed",
	});
	const form = new FormData();
	form.append("model", "whisper-1");
	form.append("file", new Blob(["RIFF audio"], { type: "audio/wav" }), "a.wav");
	const fInit = { method: "POST", headers: SDK, body: form };
	is((await s.chat(fInit, "/v1/audio/transcriptions")).status, 200);
	const opened = s.sealed()[1]?.opened;
	const ct = opened?.head.headers["Content-Type"] ?? "";
	expect(ct).toMatch(/^multipart\/form-data; boundary=/);
	const r2 = new Response(opened?.body, { headers: { "content-type": ct } });
	is((await r2.formData()).get("model"), "whisper-1");
});
it("streams SSE frames, handles 204 replies, and rejects truncation, redirects, and clear 200s", async () => {
	const gate = deferred();
	const sseH = { "Content-Type": ["text/event-stream"] };
	const sse = await setup({
		answer: () => ({
			status: 200,
			headers: sseH,
			chunks: (async function* () {
				yield 'data: {"delta":"Hel"}\n\n';
				await gate.promise;
				yield 'data: {"delta":"lo"}\n\n';
				yield "data: [DONE]\n\n";
			})(),
		}),
	});
	const reader = (await sse.chat()).body?.getReader();
	if (!reader) throw new Error("missing stream reader");
	is(dec.decode((await reader.read()).value), 'data: {"delta":"Hel"}\n\n');
	gate.resolve();
	let rest = "";
	for (let r = await reader.read(); !r.done; r = await reader.read())
		rest += dec.decode(r.value);
	is(rest, 'data: {"delta":"lo"}\n\ndata: [DONE]\n\n');
	const tAns = {
		status: 200,
		headers: sseH,
		chunks: ['data: {"delta":"Hel"}\n\n'],
		truncated: true,
	};
	const trunc = await setup({ answer: () => tAns });
	const truncMsg = "the reply ends before its final frame";
	await expect((await trunc.chat()).text()).rejects.toThrow(truncMsg);
	let t204 = false;
	const empty = await setup({
		answer: () => ({ status: 204, truncated: t204 }),
	});
	const ok204 = await empty.chat();
	eq([ok204.status, ok204.body], [204, null]);
	t204 = true;
	expect(await failMsg(empty.chat())).toContain(truncMsg);
	const onSealed = (
		r: () => {
			status: number;
			headers?: Record<string, string>;
			body?: string;
		},
	) => setup({ plain: (c) => (c.path === "/v1/sealed" ? r() : undefined) });
	const redir = await onSealed(() => ({
		status: 307,
		headers: { location: "/v1/elsewhere" },
	}));
	expect(await failMsg(redir.chat())).toContain("redirect (307)");
	let pBody = {
		status: 402,
		body: '{"error":{"code":"insufficient_balance"}}',
	};
	const plain = await onSealed(() => ({
		...pBody,
		headers: { "content-type": "application/json" },
	}));
	is((await plain.chat()).status, 402);
	pBody = { status: 200, body: '{"choices":[]}' };
	expect(await failMsg(plain.chat())).toContain("without sealing the reply");
});
it("enforces plain GETs, dispatcher, route/origin/header/head-size guards, and HTTPS origins", async () => {
	const s = await setup({
		plain: (c) =>
			c.path === "/v1/receipts/r1"
				? { status: 302, headers: { location: "https://elsewhere.example/" } }
				: undefined,
	});
	is((await s.send(`${s.at}/v1/models`, { headers: SDK })).status, 401);
	eq(s.routes(), ["GET /v1/models"]);
	const px = { through: "a proxy" };
	await s.send(`${s.at}/v1/models`, withDisp({ headers: SDK }, px));
	await s.chat(withDisp(cInit, px));
	const seen = s.sent
		.slice(1)
		.map((c) => [new URL(c.url).pathname, c.dispatcher]);
	eq(seen, [
		["/v1/models", px],
		["/v1/attestation", undefined],
		["/v1/sealed", px],
	]);
	const emb: RequestInit = { ...cInit, body: '{"input":"hi"}' };
	const dbg: RequestInit = { ...cInit, headers: { ...JHDR, "X-Debug": "1" } };
	const bigQ = `${s.at}/v1/lookup/svc/x?q=${"a".repeat(9000)}`;
	const guarded: [string, RequestInit, RegExp][] = [
		[`${s.at}/v1/embeddings`, emb, /the enclave can't seal it/],
		[
			"https://api.openai.com/v1/chat/completions",
			cInit,
			/where your API key would go/,
		],
		[
			`${s.at}/v1/chat/completions`,
			dbg,
			/^attested\(\) won't send the header x-debug:/,
		],
		[`${s.at}/v1/receipts/r1`, { headers: SDK }, /redirect \(302\)/],
		[bigQ, { headers: SDK }, /request_too_large/],
	];
	for (const [u, init, re] of guarded)
		expect(await failMsg(s.send(u, init))).toMatch(re);
	const inf = "https://inference.trymorse.ai";
	const api = "https://api.trymorse.ai";
	expect(() => att.attested({ origin: "http://api.trymorse.ai" })).toThrow(
		/^attested\(\) sends only over HTTPS/,
	);
	is(att.attested({ origin: inf }), att.attested({ origin: `${inf}/` }));
	expect(att.attested({ origin: inf })).not.toBe(att.attested({ origin: api }));
	const ab = await fail(
		att.attested()(`${inf}/v1/models`, {
			headers: SDK,
			signal: AbortSignal.abort(),
		}),
	);
	is(ab.name, "AbortError");
	expect(await failMsg(att.attested()(`${api}/v1/models`))).toContain(
		`${inf} or https://api.morseinference.com`,
	);
});
it("matches request_urls.json routing table for plain, sealed, and refused URLs", async () => {
	const raw = readFileSync(
		new URL("../testdata/request_urls.json", import.meta.url),
		"utf8",
	);
	const table = URL_TABLE.parse(JSON.parse(raw));
	const routed = await setup({ origin: table.origin });
	for (const c of table.cases) {
		const before = routed.relay.calls.length;
		const init: RequestInit = {
			method: c.method,
			headers: JHDR,
			...(c.method === "GET" ? {} : { body: "{}" }),
		};
		const ok = await routed.send(c.url, init).then(
			() => true,
			() => false,
		);
		const [call] = routed.relay.calls
			.slice(before)
			.filter((x) => x.path !== "/v1/attestation");
		if (c.sends === "refused") eq([ok, call], [false, undefined], c.url);
		else if (c.sends === "sealed")
			eq([call?.path, call?.opened?.head.path], ["/v1/sealed", c.path], c.url);
		else is(call?.path, c.path, c.url);
	}
});
it("filters verified keys, caps at four newest, and refreshes on 30-minute expiry", async () => {
	const e = mkEnc;
	const [good, unl, stale, forged, unpub] = [e(), e(), e(), e(), e()];
	const d = (k: Enc, o?: Partial<DocumentOptions>) => k.doc(o);
	const filtered = await setup({
		world: { log: w.LOG_WITHOUT_UNPUBLISHED },
		live: [good, unl, stale, forged, unpub],
		listed: () =>
			Promise.all([
				d(good),
				d(unl),
				d(unl, { pcrs: UNLISTED }),
				d(stale),
				d(stale, { timestamp: clock - 31 * MIN }),
				d(forged, { signWith: "stranger" }),
				d(unpub, { pcrs: w.UNPUBLISHED }),
			]),
	});
	is((await filtered.chat()).status, 200);
	const sKeys = filtered.sealed().map((c) => c.keyIds);
	eq(sKeys, [[await good.keyId()]]);
	const five = Array.from({ length: 5 }, mkEnc);
	const tsDoc = (k: Enc, i: number) =>
		k.doc({ timestamp: clock - (i + 1) * MIN });
	const capped = await setup({
		live: five,
		listed: () => Promise.all(five.map(tsDoc).reverse()),
	});
	await capped.chat();
	const top4 = await Promise.all(five.slice(0, 4).map((k) => k.keyId()));
	eq(capped.sealed()[0]?.keyIds, top4);
	const [oldE, youngE] = [e(), e()];
	const exp = await setup({
		live: [oldE, youngE],
		listed: () =>
			Promise.all([d(oldE, { timestamp: clock - 29 * MIN }), d(youngE)]),
	});
	await Promise.all([exp.chat(), exp.chat()]);
	is(exp.listings(), 1);
	clock += MIN + 1;
	await exp.chat();
	is(exp.listings(), 2);
});
it("handles stale-during-check, VerifyError, no-git/no-TMPDIR, and caller abort", async () => {
	const slow = mkEnc();
	const stale = await setup({
		live: [slow],
		listed: async () => [await slow.doc({ timestamp: clock - 29 * MIN })],
		github: (u) => {
			if (u.endsWith(".statement.json")) clock += 2 * MIN;
		},
	});
	has(await fail(stale.chat()), { step: "Attestation", retryable: true });
	const unl = mkEnc();
	const bad = await setup({
		live: [unl],
		listed: async () => [await unl.doc({ pcrs: UNLISTED })],
	});
	const badErr = await fail(bad.chat());
	expect(badErr).toBeInstanceOf(att.VerifyError);
	has(badErr, { step: "Allowed", retryable: false });
	vi.stubEnv("TMPDIR", "/proc/nope");
	const noGit = await setup({ world: { git: "missing" } });
	eq([(await noGit.chat()).status, noGit.world.ran], [200, []]);
	const [fetching, ready] = [deferred(), deferred()];
	const onGh = async (u: string) => {
		if (u !== ENCLAVE_UPLOAD_PACK) return;
		fetching.resolve();
		await ready.promise;
	};
	const ab = await setup({ github: onGh });
	const caller = new AbortController();
	const aborted = fail(ab.chat({ ...cInit, signal: caller.signal }));
	await fetching.promise;
	const next = ab.chat();
	caller.abort();
	is((await aborted).name, "AbortError");
	ready.resolve();
	is((await next).status, 200);
});
it("recovers from 421 sealed_key_unknown, guards 421 rotation race, and checks WeakSet guard", async () => {
	const [gone, fresh] = [mkEnc(), mkEnc()];
	const d = deferred;
	const [at421, ans421, atGet, ansGet] = [d(), d(), d(), d()];
	let gets = 0;
	const raced = await setup({
		live: [fresh],
		listed: async () => {
			if (++gets === 2) {
				atGet.resolve();
				await ansGet.promise;
			}
			return [await gone.doc()];
		},
		listedOn421: async () => {
			at421.resolve();
			await ans421.promise;
			return [await fresh.doc()];
		},
	});
	const refused = raced.chat();
	await at421.promise;
	clock += 30 * MIN;
	const fetching = raced.chat();
	await atGet.promise;
	ans421.resolve();
	is((await refused).status, 200);
	const before = raced.sealed().length;
	ansGet.resolve();
	is((await fetching).status, 200);
	await raced.chat();
	const fk = await fresh.keyId();
	const after = raced
		.sealed()
		.slice(before)
		.map((c) => c.keyIds);
	eq(after, [[fk], [fk]]);
	const [g2, a2] = [mkEnc(), mkEnc()];
	const s421 = (o?: Partial<DocumentOptions>) =>
		setup({
			live: [],
			listed: async () => [await g2.doc()],
			listedOn421: async () => [await a2.doc(o)],
		});
	is((await (await s421()).chat()).status, 421);
	const bad421 = await s421({ pcrs: UNLISTED });
	const m421 = await failMsg(bad421.chat());
	expect(m421).toContain("Nothing was sent but the first try");
	const origAdd = WeakSet.prototype.add;
	const spy = vi.spyOn(WeakSet.prototype, "add").mockImplementation(function (
		this: WeakSet<WeakKey>,
		v: WeakKey,
	) {
		return "keyId" in v ? this : origAdd.call(this, v);
	});
	try {
		const mG = await failMsg((await setup()).chat());
		expect(mG).toContain("was about to seal to a key it hadn't verified");
	} finally {
		spy.mockRestore();
	}
});
it("recovers from sealed_stale once and never moves the attestation freshness clock", async () => {
	const skewed = await setup({
		answer: staleNear(() => (clock + 40 * MIN) / 1000),
	});
	is((await skewed.chat()).status, 200);
	clock += 30 * MIN;
	is((await skewed.chat()).status, 200);
	eq([skewed.listings(), skewed.sealed().length], [2, 3]);
	const ans2 = staleNear(
		() => 0,
		() => w.NOW / 1000 + 600,
	);
	is((await (await setup({ answer: ans2 })).chat()).status, 400);
});
