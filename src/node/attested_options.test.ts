import { createHash } from "node:crypto";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { dec, toBase64 } from "../bytes.ts";
import { type DocumentOptions, forgeNitro } from "../testing/forge.ts";
import { enclaveKey } from "../testing/opener.ts";
import { type RelayOptions, startRelay } from "../testing/relay.ts";
import { fake, LIVE, NOW, type World } from "../testing/world.ts";
import {
	type AttestedReceiptInfo,
	attested,
	type SealedFetchOptions,
	sealedFetch,
} from "./attested.ts";

const MINUTE = 60_000;
const SDK = {
	Authorization: "Bearer sk_test",
	Accept: "application/json",
	"User-Agent": "OpenAI/JS 7.53.0",
};
const ANTHROPIC_HEADERS = {
	"x-api-key": "sk_anthropic_test",
	"anthropic-version": "2023-06-01",
	"anthropic-beta": "prompt-caching-2024-07-31",
	"Content-Type": "application/json",
};

let forge: Awaited<ReturnType<typeof forgeNitro>>;
beforeAll(async () => {
	forge = await forgeNitro(new Date(NOW));
});

const relays: { close: () => Promise<void> }[] = [];
afterEach(async () => {
	await Promise.all(relays.splice(0).map((r) => r.close()));
});

function enclave() {
	const key = enclaveKey();
	return {
		...key,
		document: async (o: Partial<DocumentOptions> = {}) =>
			toBase64(
				await forge.document({
					timestamp: NOW - MINUTE,
					publicKey: key.publicKey,
					environment: "prod",
					pcrs: LIVE,
					...o,
				}),
			),
	};
}

function deferred() {
	let resolve = () => {};
	const promise = new Promise<void>((r) => {
		resolve = r;
	});
	return { promise, resolve };
}

async function setup(
	o: Partial<RelayOptions> & {
		world?: World;
		options?: SealedFetchOptions;
	} = {},
) {
	const live = [enclave()];
	const relay = await startRelay({
		enclaves: () => live,
		listed: () => Promise.all(live.map((e) => e.document())),
		...o,
	});
	relays.push(relay);
	const world = fake(o.world);
	const sent: { url: string; headers: Headers }[] = [];
	const send = sealedFetch(
		relay.origin,
		{
			fetch: async (input, init) => {
				const url = String(input);
				if (!url.startsWith(relay.origin)) {
					return world.options.fetch(input, init);
				}
				sent.push({ url, headers: new Headers(init?.headers) });
				return fetch(url, init);
			},
			now: () => NOW,
			root: forge.root,
		},
		o.options,
	);
	const sealed = () => relay.calls.filter((c) => c.path === "/v1/sealed");
	const firstSealed = () => {
		const call = sealed()[0];
		if (!call) throw new Error("expected a sealed call");
		return call;
	};
	return { at: relay.origin, send, sent, sealed, firstSealed };
}

function veiledReply(extra: Record<string, string[]> = {}) {
	return () => ({
		status: 200,
		headers: {
			"Content-Type": ["application/json"],
			"X-Privacy-Veil": ["applied"],
			...extra,
		},
		chunks: ['{"ok":true}'],
	});
}

describe("Anthropic x-api-key and synced plain routes", () => {
	it("accepts x-api-key, drops anthropic-* headers, and forwards auth on outer /v1/sealed", async () => {
		const s = await setup();
		const body =
			'{"model":"claude-sonnet-4-5","max_tokens":32,"messages":[{"role":"user","content":"hi"}]}';
		const res = await s.send(`${s.at}/v1/messages`, {
			method: "POST",
			headers: ANTHROPIC_HEADERS,
			body,
		});
		expect(res.status).toBe(200);
		expect(Object.fromEntries(s.sent.at(-1)?.headers ?? [])).toEqual({
			authorization: "Bearer sk_anthropic_test",
			"content-type": "application/morse-sealed",
		});
		const call = s.firstSealed();
		expect(call.opened?.head.headers).toEqual({
			"Content-Type": "application/json",
		});
		expect(
			Object.keys(call.headers).filter((h) => h.startsWith("anthropic-")),
		).toEqual([]);
	});

	it("passes newly synced plain GET routes through unsealed with x-api-key", async () => {
		const s = await setup({
			plain: (call) => ({
				status: 200,
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					path: call.path,
					key: call.headers["x-api-key"],
				}),
			}),
		});
		for (const path of [
			"/v1/key",
			"/v1/models/openai/gpt-4o",
			"/v1/catalog",
			"/v1/speeds",
			"/v1/speeds/openai/gpt-4o",
			"/v1/version",
		]) {
			const res = await s.send(`${s.at}${path}`, {
				method: "GET",
				headers: { "x-api-key": "sk_anthropic_test" },
			});
			expect(res.status).toBe(200);
			expect(await res.json()).toEqual({ path, key: "sk_anthropic_test" });
		}
		expect(s.sealed()).toEqual([]);
	});
});

describe("attested() floor and privacyVeil across dialects", () => {
	it("applies floor and privacyVeil across /v1/messages, /v1/responses, and /v1/messages/count_tokens", async () => {
		const s = await setup({
			options: { floor: "tee", privacyVeil: { report: true } },
			answer: (opened) => {
				const headers: Record<string, string[]> = {
					"Content-Type": ["application/json"],
				};
				if (opened.head.path !== "/v1/messages/count_tokens") {
					headers["X-Privacy-Veil"] = ["applied"];
				}
				return { status: 200, headers, chunks: ['{"ok":true}'] };
			},
		});

		for (const [path, body] of [
			[
				"/v1/messages",
				'{"model":"m","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}',
			],
			["/v1/responses", '{"model":"m","input":"hi"}'],
			[
				"/v1/messages/count_tokens",
				'{"model":"m","messages":[{"role":"user","content":"hi"}]}',
			],
		] as const) {
			const res = await s.send(`${s.at}${path}`, {
				method: "POST",
				headers: ANTHROPIC_HEADERS,
				body,
			});
			expect(res.status).toBe(200);
		}

		const calls = s.sealed();
		expect(calls).toHaveLength(3);
		const partitions = calls.map((c) => c.opened?.head.privacy_veil_partition);
		expect(partitions[0]).toMatch(/^[A-Za-z0-9_-]{22}$/);
		expect(partitions[1]).toBe(partitions[0]);
		expect(partitions[2]).toBe(partitions[0]);
		for (const call of calls) {
			expect(call.opened?.head.privacy_veil).toEqual({ report: true });
			const parsed = JSON.parse(
				dec.decode(call.opened?.body ?? new Uint8Array()),
			) as {
				provider?: { min_privacy?: string };
				privacy_veil?: unknown;
			};
			expect(parsed.provider?.min_privacy).toBe("tee");
			expect(parsed.privacy_veil).toBeUndefined();
		}
	});
});

describe("attested() policy enforcement and refusals", () => {
	it("preserves a stricter min_privacy, strips body privacy_veil into head, and refuses violations", async () => {
		const s = await setup({
			options: { floor: "private", privacyVeil: true },
			answer: veiledReply(),
		});

		const res = await s.send(`${s.at}/v1/chat/completions`, {
			method: "POST",
			headers: { ...SDK, "Content-Type": "application/json" },
			body: '{"model":"m","provider":{"min_privacy":"tee"},"privacy_veil":{"report":true},"messages":[{"role":"user","content":"hi"}]}',
		});
		expect(res.status).toBe(200);
		const call = s.firstSealed();
		expect(call.opened?.head.privacy_veil).toEqual({ report: true });
		expect(
			JSON.parse(dec.decode(call.opened?.body ?? new Uint8Array())),
		).toMatchObject({ provider: { min_privacy: "tee" } });

		await expect(
			s.send(`${s.at}/v1/messages`, {
				method: "POST",
				headers: ANTHROPIC_HEADERS,
				body: '{"model":"m","privacy_veil":false,"messages":[]}',
			}),
		).rejects.toThrow(/privacy_veil: false/);

		await expect(
			s.send(`${s.at}/v1/search`, {
				method: "POST",
				headers: { ...SDK, "Content-Type": "application/json" },
				body: '{"query":"hi"}',
			}),
		).rejects.toThrow(/floor applies only/);

		expect(s.sealed()).toHaveLength(1);
	});

	it("withholds a chat reply missing X-Privacy-Veil: applied when privacyVeil is on", async () => {
		const s = await setup({
			options: { privacyVeil: true },
			answer: () => ({
				status: 200,
				headers: { "Content-Type": ["application/json"] },
				chunks: ['{"ok":true}'],
			}),
		});
		await expect(
			s.send(`${s.at}/v1/messages`, {
				method: "POST",
				headers: ANTHROPIC_HEADERS,
				body: '{"model":"m","max_tokens":16,"messages":[]}',
			}),
		).rejects.toThrow(/X-Privacy-Veil: applied/);
	});
});

describe("attested() receipt hashing and E2EE header edge cases", () => {
	it("hashes the post-rewrite sealed body for onReceipt when floor and privacyVeil transform it", async () => {
		const receiptId = "mrcpt_0123456789abcdef0123456789abcdef";
		let received: AttestedReceiptInfo | undefined;
		const gotReceipt = deferred();
		const s = await setup({
			options: {
				floor: "tee",
				privacyVeil: true,
				onReceipt: (info) => {
					received = info;
					gotReceipt.resolve();
				},
			},
			answer: veiledReply({ "X-Morse-Receipt-Id": [receiptId] }),
		});
		const res = await s.send(`${s.at}/v1/messages`, {
			method: "POST",
			headers: ANTHROPIC_HEADERS,
			body: '{"model":"m","privacy_veil":{"report":true},"messages":[]}',
		});
		expect(await res.text()).toBe('{"ok":true}');
		await gotReceipt.promise;
		const sealedBody = s.firstSealed().opened?.body ?? new Uint8Array();
		const expectedReqSha = createHash("sha256")
			.update(sealedBody)
			.digest("hex");
		expect(received).toEqual({
			receiptId,
			requestSha256: expectedReqSha,
			responseSha256: createHash("sha256").update('{"ok":true}').digest("hex"),
			url: `${s.at}/v1/messages`,
			method: "POST",
			status: 200,
		});
	});

	it("does not treat an empty E2EE header as E2EE when enforcing floor and privacyVeil", async () => {
		const s = await setup({
			options: { floor: "tee", privacyVeil: true },
			answer: veiledReply(),
		});
		const res = await s.send(`${s.at}/v1/messages`, {
			method: "POST",
			headers: { ...ANTHROPIC_HEADERS, "X-E2EE-Version": "" },
			body: '{"model":"m","messages":[]}',
		});
		expect(res.status).toBe(200);
		const call = s.firstSealed();
		expect(call.opened?.head.privacy_veil).toBe(true);
		expect(
			JSON.parse(dec.decode(call.opened?.body ?? new Uint8Array())),
		).toMatchObject({ provider: { min_privacy: "tee" } });
	});
});

describe("attested() privacyVeil option validation", () => {
	it("validates privacyVeil at construction and snapshots plain-object options", async () => {
		expect(() =>
			Reflect.apply(attested, undefined, [
				JSON.parse(
					'{"origin":"https://inference.trymorse.ai","privacyVeil":"true"}',
				),
			]),
		).toThrow(TypeError);
		expect(() =>
			Reflect.apply(attested, undefined, [
				JSON.parse(
					'{"origin":"https://inference.trymorse.ai","privacyVeil":[]}',
				),
			]),
		).toThrow(TypeError);

		const mutable: Record<string, boolean> = { report: true };
		const s = await setup({
			options: { privacyVeil: mutable },
			answer: veiledReply(),
		});
		mutable.report = false;
		const res = await s.send(`${s.at}/v1/messages`, {
			method: "POST",
			headers: ANTHROPIC_HEADERS,
			body: '{"model":"m","messages":[]}',
		});
		expect(res.status).toBe(200);
		expect(s.firstSealed().opened?.head.privacy_veil).toEqual({ report: true });
	});
});
