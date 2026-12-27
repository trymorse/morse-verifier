import { createHash } from "node:crypto";
import { deflateSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import {
	buildCommitPack,
	ENCLAVE_PACK,
	enclaveAdvertisement,
	LIVE,
	LIVE_COMMIT,
	LOG,
} from "../testing/world.ts";
import { Unfinished } from "./io.ts";
import {
	ENCLAVE_REFS,
	ENCLAVE_UPLOAD_PACK,
	findRelease,
	parseLog,
	parsePackCommits,
	readReleases,
	walkMainCommits,
} from "./source.ts";

const over = (fetchFn: typeof fetch) => ({
	fetch: fetchFn,
	sleep: async () => {},
});
const P = (c: string) => c.repeat(96);
const commit = (c: string) => c.repeat(40);
const message = (name: string, rootfs = true) =>
	`${name}\n\nPCR0 ${P("a")}\nPCR1 ${P("b")}\nPCR2 ${P("c")}\n${rootfs ? `rootfs sha256 ${"d".repeat(64)}\n` : ""}`;

describe("parseLog", () => {
	it("reads every release on morse-enclave's main, newest first", () => {
		const releases = parseLog(LOG);
		expect(releases).toHaveLength(60);
		expect(releases[0]).toEqual({
			name: "v2026.11.15",
			commit: LIVE_COMMIT,
			pcrs: LIVE,
			rootfs:
				"e6861e0baa7bc961123d7d9e44360e834cc40c36cd30629db501f034df26ea92",
		});
		expect(releases.at(-1)?.name).toBe("v2026.10.2");
	});

	it("reads a message without a rootfs line, or without its last newline", () => {
		const log = [
			`${commit("1")}\n${message("v1")}`,
			`${commit("2")}\n${message("v2", false)}`,
			`${commit("3")}\n${message("v3").trimEnd()}`,
		].join("\0");
		expect(parseLog(log).map((r) => [r.name, r.rootfs])).toEqual([
			["v1", "d".repeat(64)],
			["v2", null],
			["v3", "d".repeat(64)],
		]);
	});

	it("leaves out a commit whose message is not a release's", () => {
		const log = [
			`${commit("1")}\nFix the README\n`,
			`${commit("2")}\n${message("v2")}\n`,
			`${commit("3")}\n${message("v3").replace("PCR1", "PCR9")}`,
			`${commit("4")}\n${message("v4").toUpperCase()}`,
			`${commit("5")}\n${message("two words")}`,
			`not a commit\n${message("v6")}`,
		].join("\0");
		expect(parseLog(log)).toEqual([]);
	});
});

describe("findRelease", () => {
	const releases = parseLog(LOG);
	it("finds a release by its name or its commit", () => {
		expect(findRelease(releases, "v2026.11.15")?.commit).toBe(LIVE_COMMIT);
		expect(findRelease(releases, LIVE_COMMIT)?.name).toBe("v2026.11.15");
		expect(findRelease(releases, LIVE_COMMIT.slice(0, 12))).toBeUndefined();
		expect(findRelease(releases, "v1.8.2")).toBeUndefined();
	});

	it("finds a 40-hex pin by its commit alone, though a newer commit's subject is that hex", () => {
		const shadowed = parseLog(
			[
				`${commit("e")}\n${message(LIVE_COMMIT)}`,
				`${commit("d")}\n${message(commit("9"))}`,
				LOG,
			].join("\0"),
		);
		expect(shadowed[0]).toMatchObject({
			name: LIVE_COMMIT,
			commit: commit("e"),
		});
		expect(findRelease(shadowed, LIVE_COMMIT)).toMatchObject({
			name: "v2026.11.15",
			commit: LIVE_COMMIT,
			pcrs: LIVE,
		});
		expect(findRelease(shadowed, commit("9"))).toBeUndefined();
	});
});

function packHeader(type: number, size: number): Buffer {
	const bytes: number[] = [];
	let first = (type << 4) | (size & 0x0f);
	let rem = size >> 4;
	if (rem > 0) first |= 0x80;
	bytes.push(first);
	while (rem > 0) {
		let next = rem & 0x7f;
		rem >>= 7;
		if (rem > 0) next |= 0x80;
		bytes.push(next);
	}
	return Buffer.from(bytes);
}

function encodeVarint(n: number): Buffer {
	const out: number[] = [];
	let v = n;
	do {
		let b = v & 0x7f;
		v >>= 7;
		if (v > 0) b |= 0x80;
		out.push(b);
	} while (v > 0);
	return Buffer.from(out);
}

function encodeOfsDistance(distance: number): Buffer {
	const bytes = [distance & 0x7f];
	let d = distance >> 7;
	while (d > 0) {
		d -= 1;
		bytes.unshift((d & 0x7f) | 0x80);
		d >>= 7;
	}
	return Buffer.from(bytes);
}

describe("readReleases (pure-HTTPS Git smart HTTP)", () => {
	it("fetches info/refs and git-upload-pack with filter tree:0 and parses the real enclave pack", async () => {
		const seen: { url: string; method: string; body: string }[] = [];
		const fetchFn = (async (
			input: string | URL | Request,
			init?: RequestInit,
		) => {
			const url = String(input);
			seen.push({
				url,
				method: init?.method ?? "GET",
				body: typeof init?.body === "string" ? init.body : "",
			});
			if (url === ENCLAVE_REFS) {
				return new Response(enclaveAdvertisement(LIVE_COMMIT), { status: 200 });
			}
			if (url === ENCLAVE_UPLOAD_PACK) {
				return new Response(
					Buffer.concat([Buffer.from("0008NAK\n"), ENCLAVE_PACK]),
					{ status: 200 },
				);
			}
			return new Response("not found", { status: 404 });
		}) as typeof fetch;

		const releases = await readReleases(over(fetchFn));
		expect(releases).toHaveLength(60);
		expect(releases[0]).toEqual({
			name: "v2026.11.15",
			commit: LIVE_COMMIT,
			pcrs: LIVE,
			rootfs:
				"e6861e0baa7bc961123d7d9e44360e834cc40c36cd30629db501f034df26ea92",
		});
		expect(seen[0]).toMatchObject({ url: ENCLAVE_REFS, method: "GET" });
		const uploadReq = seen[1];
		expect(uploadReq?.url).toBe(ENCLAVE_UPLOAD_PACK);
		expect(uploadReq?.method).toBe("POST");
		expect(uploadReq?.body).toContain(`want ${LIVE_COMMIT} no-progress filter`);
		expect(uploadReq?.body).toContain("filter tree:0\n");
	});

	it("rejects tampered pack bytes, broken parent chains, and ignores unlinked injected commits", () => {
		const { tip, pack } = buildCommitPack([message("v2"), message("v1")]);
		const tampered = Uint8Array.from(pack);
		const lastIdx = tampered.length - 1;
		tampered[lastIdx] = (tampered[lastIdx] ?? 0) ^ 1;
		expect(() => parsePackCommits(tampered)).toThrow(Unfinished);

		const commits = parsePackCommits(pack);
		expect(walkMainCommits(commits, tip).map((r) => r.name)).toEqual([
			"v2",
			"v1",
		]);

		const unlinked = buildCommitPack([message("v-rogue")]);
		const merged = new Map([...commits, ...parsePackCommits(unlinked.pack)]);
		expect(walkMainCommits(merged, tip).map((r) => r.name)).toEqual([
			"v2",
			"v1",
		]);

		const broken = new Map([[tip, commits.get(tip) as Uint8Array]]);
		expect(() => walkMainCommits(broken, tip)).toThrow(Unfinished);
	});
});

describe("parsePackCommits delta inflation", () => {
	it("inflates OBJ_OFS_DELTA and OBJ_REF_DELTA commits and verifies their SHA-1", () => {
		const baseCommit = Buffer.from(
			`tree ${"4b825dc642cb6eb9a060e54bf8d69288fbee4904"}\nauthor CI <ci@trymorse.ai> 1 +0000\ncommitter CI <ci@trymorse.ai> 1 +0000\n\n${message("v1")}`,
			"utf8",
		);
		const baseSha = createHash("sha1")
			.update(`commit ${baseCommit.length}\0`)
			.update(baseCommit)
			.digest("hex");
		const childCommit = Buffer.from(
			`tree ${"4b825dc642cb6eb9a060e54bf8d69288fbee4904"}\nparent ${baseSha}\nauthor CI <ci@trymorse.ai> 2 +0000\ncommitter CI <ci@trymorse.ai> 2 +0000\n\n${message("v2")}`,
			"utf8",
		);
		const childSha = createHash("sha1")
			.update(`commit ${childCommit.length}\0`)
			.update(childCommit)
			.digest("hex");
		const grandCommit = Buffer.from(
			`tree ${"4b825dc642cb6eb9a060e54bf8d69288fbee4904"}\nparent ${childSha}\nauthor CI <ci@trymorse.ai> 3 +0000\ncommitter CI <ci@trymorse.ai> 3 +0000\n\n${message("v3")}`,
			"utf8",
		);
		const grandSha = createHash("sha1")
			.update(`commit ${grandCommit.length}\0`)
			.update(grandCommit)
			.digest("hex");

		const insertDelta = (srcLen: number, dst: Buffer) => {
			const parts: Buffer[] = [encodeVarint(srcLen), encodeVarint(dst.length)];
			for (let off = 0; off < dst.length; off += 127) {
				const chunk = dst.subarray(off, Math.min(off + 127, dst.length));
				parts.push(Buffer.from([chunk.length]), chunk);
			}
			return Buffer.concat(parts);
		};

		const obj1 = Buffer.concat([
			packHeader(1, baseCommit.length),
			deflateSync(baseCommit),
		]);
		const delta2 = insertDelta(baseCommit.length, childCommit);
		const obj2 = Buffer.concat([
			packHeader(6, delta2.length),
			encodeOfsDistance(obj1.length),
			deflateSync(delta2),
		]);
		const delta3 = insertDelta(childCommit.length, grandCommit);
		const obj3 = Buffer.concat([
			packHeader(7, delta3.length),
			Buffer.from(childSha, "hex"),
			deflateSync(delta3),
		]);

		const head = Buffer.alloc(12);
		head.write("PACK", 0, "latin1");
		head.writeUInt32BE(2, 4);
		head.writeUInt32BE(3, 8);
		const body = Buffer.concat([head, obj1, obj2, obj3]);
		const pack = Buffer.concat([
			body,
			createHash("sha1").update(body).digest(),
		]);

		const commits = parsePackCommits(pack);
		expect(
			walkMainCommits(commits, grandSha).map((r) => [r.name, r.commit]),
		).toEqual([
			["v3", grandSha],
			["v2", childSha],
			["v1", baseSha],
		]);
	});
});

describe("readReleases and PACK v2 error handling", () => {
	it("throws Unfinished on smart HTTP ERR or non-200 replies", async () => {
		const errFetch = (async (input: string | URL | Request) => {
			if (String(input) === ENCLAVE_REFS) {
				return new Response(enclaveAdvertisement(LIVE_COMMIT), { status: 200 });
			}
			const errLine = "ERR want not valid\n";
			const pkt = (errLine.length + 4).toString(16).padStart(4, "0") + errLine;
			return new Response(pkt, { status: 200 });
		}) as typeof fetch;
		await expect(readReleases(over(errFetch))).rejects.toThrow(Unfinished);

		const failFetch = (async () =>
			new Response("nope", { status: 503 })) as typeof fetch;
		await expect(readReleases(over(failFetch))).rejects.toThrow(Unfinished);
	});

	it("rejects truncated or high-bit copy commands and overflowing OFS_DELTA offsets", () => {
		const baseCommit = Buffer.from(
			`tree ${"4b825dc642cb6eb9a060e54bf8d69288fbee4904"}\nauthor CI <ci@trymorse.ai> 1 +0000\ncommitter CI <ci@trymorse.ai> 1 +0000\n\n${message("v1")}`,
			"utf8",
		);
		const obj1 = Buffer.concat([
			packHeader(1, baseCommit.length),
			deflateSync(baseCommit),
		]);
		const wrapPack = (secondObj: Buffer) => {
			const head = Buffer.alloc(12);
			head.write("PACK", 0, "latin1");
			head.writeUInt32BE(2, 4);
			head.writeUInt32BE(2, 8);
			const body = Buffer.concat([head, obj1, secondObj]);
			return Buffer.concat([body, createHash("sha1").update(body).digest()]);
		};

		const highBitDelta = Buffer.concat([
			encodeVarint(baseCommit.length),
			encodeVarint(4),
			Buffer.from([0x80 | 0x08 | 0x10, 0x80, 0x04]),
		]);
		const highBitObj = Buffer.concat([
			packHeader(6, highBitDelta.length),
			encodeOfsDistance(obj1.length),
			deflateSync(highBitDelta),
		]);
		expect(() => parsePackCommits(wrapPack(highBitObj))).toThrow(Unfinished);

		const truncatedDelta = Buffer.concat([
			encodeVarint(baseCommit.length),
			encodeVarint(4),
			Buffer.from([0x80 | 0x01 | 0x10]),
		]);
		const truncatedObj = Buffer.concat([
			packHeader(6, truncatedDelta.length),
			encodeOfsDistance(obj1.length),
			deflateSync(truncatedDelta),
		]);
		expect(() => parsePackCommits(wrapPack(truncatedObj))).toThrow(Unfinished);

		const overflowOfs = Buffer.from([0x8f, 0xff, 0xff, 0xff, 0x01]);
		const dummyDelta = Buffer.concat([
			encodeVarint(baseCommit.length),
			encodeVarint(1),
			Buffer.from([0x01, 0x61]),
		]);
		const overflowObj = Buffer.concat([
			packHeader(6, dummyDelta.length),
			overflowOfs,
			deflateSync(dummyDelta),
		]);
		expect(() => parsePackCommits(wrapPack(overflowObj))).toThrow(Unfinished);
	});

	it("wraps mid-stream git-upload-pack read failures as Unfinished", async () => {
		const brokenStreamFetch = (async (input: string | URL | Request) => {
			if (String(input) === ENCLAVE_REFS) {
				return new Response(enclaveAdvertisement(LIVE_COMMIT), { status: 200 });
			}
			const stream = new ReadableStream<Uint8Array>({
				pull(controller) {
					controller.error(new Error("socket closed mid-pack"));
				},
			});
			return new Response(stream, { status: 200 });
		}) as typeof fetch;
		await expect(readReleases(over(brokenStreamFetch))).rejects.toThrow(
			Unfinished,
		);
	});
});
