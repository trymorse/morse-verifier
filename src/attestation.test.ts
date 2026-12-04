import { x25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";
import {
	type ProxyTrustAnchors,
	UnattestedError,
	verifyInstances,
} from "./attestation.ts";
import { type Bytes, hex, toBase64 } from "./bytes.ts";
import { NITRO_ROOT } from "./nitro_root.ts";
import { xwingPublicKey } from "./seal.ts";
import {
	type DocumentOptions,
	forgeNitro,
	pinOf,
	standIn,
} from "./testing/forge.ts";

const MINUTE = 60_000;
const newKey = () =>
	x25519.getPublicKey(x25519.utils.randomSecretKey()) as Bytes;
const now = Date.now();
const dev: ProxyTrustAnchors = {
	environment: "dev",
	pins: [pinOf()],
	root: NITRO_ROOT,
	standIns: true,
};

describe("verifyInstances", () => {
	it("keeps every instance that passes, newest first, and expires with the oldest", async () => {
		const [a, b] = [newKey(), newKey()];
		const proxyKeys = await verifyInstances(
			[
				standIn({ publicKey: a, timestamp: now - 9 * MINUTE }),
				standIn({ publicKey: b, timestamp: now - MINUTE }),
				"not base64!",
				standIn({ environment: "prod", publicKey: newKey(), timestamp: now }),
			],
			dev,
			now,
		);
		expect(proxyKeys.keys.map((k) => hex(k.publicKey))).toEqual([
			hex(b),
			hex(a),
		]);
		expect(proxyKeys.expiresAt).toBe(now - 9 * MINUTE + 30 * MINUTE);
	});

	it("seals to at most four keys, and to one key once", async () => {
		const repeated = newKey();
		const instances = [
			standIn({ publicKey: repeated, timestamp: now - 2 * MINUTE }),
			standIn({ publicKey: repeated, timestamp: now - MINUTE }),
			...Array.from({ length: 5 }, (_, i) =>
				standIn({ publicKey: newKey(), timestamp: now - (3 + i) * MINUTE }),
			),
		];
		const { keys } = await verifyInstances(instances, dev, now);
		expect(keys).toHaveLength(4);
		expect(hex(keys[0].publicKey)).toBe(hex(repeated));
		expect(keys[0].issuedAt).toBe(now - MINUTE);
	});

	it("names why each instance was refused when none passes", async () => {
		const refused = await verifyInstances(
			[
				standIn({ publicKey: newKey(), timestamp: now }),
				toBase64(new Uint8Array([0x84, 0x40])),
			],
			{ ...dev, standIns: false },
			now,
		).catch((e: unknown) => e);
		expect(refused).toBeInstanceOf(UnattestedError);
		expect((refused as UnattestedError).refusals.map((r) => r.message)).toEqual(
			[
				expect.stringMatching(/stand-in document, which this build refuses/),
				expect.stringMatching(/CBOR ends early/),
			],
		);
		expect((refused as UnattestedError).unpinned).toBe(false);
		await expect(verifyInstances([], dev, now)).rejects.toThrow(
			/lists no attested instance/,
		);
	});

	it("accepts a Nitro document that chains to the root and whose PCRs are pinned", async () => {
		const forge = await forgeNitro();
		const publicKey = newKey();
		const { keys } = await verifyInstances(
			[toBase64(await forge.document({ timestamp: now - MINUTE, publicKey }))],
			{ ...dev, standIns: false, root: forge.root, pins: [pinOf()] },
			now,
		);
		expect(keys.map((k) => hex(k.publicKey))).toEqual([hex(publicKey)]);
	});

	it("calls a document that verifies but names an image no pin does unpinned, and a revoked or forged one not", async () => {
		const forge = await forgeNitro();
		const document = async (o: Partial<DocumentOptions> = {}) =>
			toBase64(
				await forge.document({
					timestamp: now - MINUTE,
					publicKey: newKey(),
					...o,
				}),
			);
		const trust = { ...dev, standIns: false, root: forge.root };
		const unpinned = (instances: string[], pins = [pinOf()]) =>
			verifyInstances(instances, { ...trust, pins }, now).then(
				() => "attested",
				(e: UnattestedError) => e.unpinned,
			);
		expect(
			await unpinned([await document()], [pinOf({ pcr0: "b0".repeat(48) })]),
		).toBe(true);
		expect(await unpinned([await document()], [pinOf({ revoked: true })])).toBe(
			false,
		);
		expect(await unpinned([await document({ signWith: "stranger" })], [])).toBe(
			false,
		);
	});
	// why: the approved fix for the proxy_unattested failures in Grafana, whose reason the app did
	// not report: each stage of a document names itself when it refuses.
	it("names the stage each document was refused at, from the first instance's", async () => {
		const forge = await forgeNitro();
		const document = async (o: Partial<DocumentOptions> = {}) =>
			toBase64(
				await forge.document({
					timestamp: now - MINUTE,
					publicKey: newKey(),
					...o,
				}),
			);
		const trust = { ...dev, standIns: false, root: forge.root };
		const checkOf = (instances: string[], pins = [pinOf()]) =>
			verifyInstances(instances, { ...trust, pins }, now).then(
				() => "attested",
				(e: UnattestedError) => e.check,
			);
		const zero = "00".repeat(48);
		expect(await checkOf([])).toBe("no_instance");
		expect(await checkOf([toBase64(new Uint8Array([0x84, 0x40]))])).toBe(
			"doc_other",
		);
		expect(
			await checkOf([await document({ timestamp: now - 31 * MINUTE })]),
		).toBe("doc_stale");
		expect(
			await checkOf([await document({ timestamp: now + 6 * MINUTE })]),
		).toBe("doc_clock_ahead");
		expect(await checkOf([await document({ signWith: "stranger" })])).toBe(
			"doc_signature",
		);
		const other = await forgeNitro();
		expect(
			await verifyInstances(
				[await document()],
				{ ...trust, root: other.root, pins: [pinOf()] },
				now,
			).then(
				() => "attested",
				(e: UnattestedError) => e.check,
			),
		).toBe("doc_chain");
		expect(await checkOf([await document({ alg: -7 })])).toBe("doc_unreadable");
		expect(
			await checkOf([
				await document({ pcrs: { pcr0: zero, pcr1: zero, pcr2: zero } }),
			]),
		).toBe("doc_image");
		expect(await checkOf([await document()], [pinOf({ revoked: true })])).toBe(
			"doc_image",
		);
		expect(
			await checkOf([await document()], [pinOf({ pcr0: "b0".repeat(48) })]),
		).toBe("doc_unpinned");
		expect(
			await checkOf([await document({ userData: new Uint8Array(8) })]),
		).toBe("doc_key");
	});
});

describe("verifyInstances with the relay's X-Wing keys", () => {
	const xwing = () =>
		xwingPublicKey(crypto.getRandomValues(new Uint8Array(32)));

	it("holds each instance's X-Wing key whose SHA-256 its document attests, a stand-in's too, whatever the listing's order", async () => {
		const [ka, kb] = [xwing(), xwing()];
		const [a, b] = [newKey(), newKey()];
		const { keys } = await verifyInstances(
			[
				standIn({ publicKey: a, xwingPublicKey: ka, timestamp: now - MINUTE }),
				standIn({
					publicKey: b,
					xwingPublicKey: kb,
					timestamp: now - 2 * MINUTE,
				}),
			],
			dev,
			now,
			[toBase64(kb), "", toBase64(ka)],
		);
		expect(
			keys.map((k) => hex(k.xwing?.publicKey ?? new Uint8Array())),
		).toEqual([hex(ka), hex(kb)]);
		expect(keys.map((k) => hex(k.publicKey))).toEqual([hex(a), hex(b)]);
	});

	it("holds none for a version 1 document, or a listing that offers a key its document does not attest", async () => {
		const [attested, forged] = [xwing(), xwing()];
		const { keys } = await verifyInstances(
			[
				standIn({ publicKey: newKey(), timestamp: now }),
				standIn({
					publicKey: newKey(),
					xwingPublicKey: attested,
					timestamp: now - MINUTE,
				}),
			],
			dev,
			now,
			[toBase64(forged)],
		);
		expect(keys.map((k) => k.xwing)).toEqual([undefined, undefined]);
		expect(keys[1].xwingSha256).toBeDefined();
	});
});
