import { createHash } from "node:crypto";
import { inflateSync } from "node:zlib";
import { z } from "zod";
import { concat } from "../bytes.ts";
import type { Pcrs } from "../pins.ts";
import { causeOf, get, Unfinished } from "./io.ts";

export const REPO = "github.com/trymorse/morse-enclave";
export const ENCLAVE_REFS = `https://${REPO}.git/info/refs?service=git-upload-pack`;
export const ENCLAVE_UPLOAD_PACK = `https://${REPO}.git/git-upload-pack`;

const MAIN_BRANCH = "refs/heads/main";
const MAX_PACK_BODY = 16 << 20;
const MAX_OBJECT_SIZE = 1 << 20;
const SHA_RE = /^[0-9a-f]{40}$/;

const OBJ_COMMIT = 1;
const OBJ_TREE = 2;
const OBJ_BLOB = 3;
const OBJ_TAG = 4;
const OBJ_OFS_DELTA = 6;
const OBJ_REF_DELTA = 7;

const TYPE_NAMES: Readonly<Record<number, string>> = {
	[OBJ_COMMIT]: "commit",
	[OBJ_TREE]: "tree",
	[OBJ_BLOB]: "blob",
	[OBJ_TAG]: "tag",
};

/** The message Morse's CI writes on each release commit, which Morse's sealing sidecar reads
 * too. */
const MESSAGE =
	/^(\S+)\n\nPCR0 ([0-9a-f]{96})\nPCR1 ([0-9a-f]{96})\nPCR2 ([0-9a-f]{96})\n(?:rootfs sha256 ([0-9a-f]{64})\n)?$/;

export interface Release {
	readonly name: string;
	readonly commit: string;
	readonly pcrs: Pcrs;
	readonly rootfs: string | null;
}

export const samePcrs = (a: Pcrs, b: Pcrs) =>
	a.pcr0 === b.pcr0 && a.pcr1 === b.pcr1 && a.pcr2 === b.pcr2;

function pktLine(line: string | null): string {
	if (line === null) return "0000";
	return (line.length + 4).toString(16).padStart(4, "0") + line;
}

function readPktLine(
	buf: Buffer,
	at: number,
): { line: string | null; next: number } | undefined {
	if (at + 4 > buf.length) return undefined;
	const size = buf.toString("latin1", at, at + 4);
	if (!/^[0-9a-f]{4}$/.test(size)) return undefined;
	const n = Number.parseInt(size, 16);
	if (n === 0) return { line: null, next: at + 4 };
	if (n < 4 || at + n > buf.length) return undefined;
	return { line: buf.toString("latin1", at + 4, at + n), next: at + n };
}

function mainTipFromRefs(body: Uint8Array): string | undefined {
	const buf = Buffer.from(body);
	const first = readPktLine(buf, 0);
	if (first?.line !== "# service=git-upload-pack\n") return undefined;
	const flush = readPktLine(buf, first.next);
	if (!flush || flush.line !== null) return undefined;
	let at = flush.next;
	while (at < buf.length) {
		const pkt = readPktLine(buf, at);
		if (!pkt) return undefined;
		at = pkt.next;
		if (pkt.line === null) return undefined;
		const headPart = pkt.line.replace(/\n$/, "").split("\0")[0] ?? "";
		const [sha, name] = headPart.split(" ");
		if (name === MAIN_BRANCH && sha && SHA_RE.test(sha)) return sha;
	}
	return undefined;
}

function stripUploadPackPkts(body: Uint8Array): Uint8Array {
	const buf = Buffer.from(body);
	let at = 0;
	while (at < buf.length) {
		const pkt = readPktLine(buf, at);
		if (!pkt) {
			throw new Unfinished(`${ENCLAVE_UPLOAD_PACK} sent malformed pkt-lines`);
		}
		at = pkt.next;
		if (pkt.line === null) continue;
		if (pkt.line === "NAK\n") return body.subarray(at);
		if (pkt.line.startsWith("ERR ")) {
			throw new Unfinished(
				`${ENCLAVE_UPLOAD_PACK} answered ${pkt.line.trim()}`,
			);
		}
	}
	throw new Unfinished(`${ENCLAVE_UPLOAD_PACK} ended before NAK`);
}

function gitObjectHash(typeName: string, data: Uint8Array): string {
	return createHash("sha1")
		.update(`${typeName} ${data.length}\0`)
		.update(data)
		.digest("hex");
}

function byteAt(buf: Uint8Array, index: number, reason: string): number {
	const value = buf[index];
	if (value === undefined) throw new Unfinished(reason);
	return value;
}

function readPackHeader(
	pack: Uint8Array,
	offset: number,
	end: number,
): { type: number; size: number; next: number } {
	if (offset >= end) throw new Unfinished("git pack ended inside object head");
	let c = byteAt(pack, offset++, "git pack ended inside object head");
	const type = (c >> 4) & 7;
	let size = c & 0x0f;
	let shift = 4;
	while ((c & 0x80) !== 0) {
		if (offset >= end || shift >= 32) {
			throw new Unfinished("git pack object size is malformed");
		}
		c = byteAt(pack, offset++, "git pack object size is malformed");
		size += (c & 0x7f) * 2 ** shift;
		shift += 7;
	}
	if (size > MAX_OBJECT_SIZE) {
		throw new Unfinished(`git pack object is ${size} bytes, over limit`);
	}
	return { type, size, next: offset };
}

function readOfsDeltaOffset(
	pack: Uint8Array,
	offset: number,
	end: number,
	entryOffset: number,
): { distance: number; next: number } {
	if (offset >= end) throw new Unfinished("git pack OFS_DELTA truncated");
	let b = byteAt(pack, offset++, "git pack OFS_DELTA truncated");
	let distance = b & 0x7f;
	while ((b & 0x80) !== 0) {
		if (offset >= end) throw new Unfinished("git pack OFS_DELTA truncated");
		b = byteAt(pack, offset++, "git pack OFS_DELTA truncated");
		distance = (distance + 1) * 128 + (b & 0x7f);
		if (distance > entryOffset) {
			throw new Unfinished("git pack OFS_DELTA offset out of range");
		}
	}
	if (distance <= 0 || distance > entryOffset) {
		throw new Unfinished("git pack OFS_DELTA offset out of range");
	}
	return { distance, next: offset };
}

function readDeltaSize(
	delta: Uint8Array,
	offset: number,
): { value: number; next: number } {
	let value = 0;
	let shift = 0;
	for (;;) {
		if (offset >= delta.length || shift >= 32) {
			throw new Unfinished("git delta size header is truncated");
		}
		const b = byteAt(delta, offset++, "git delta size header is truncated");
		value += (b & 0x7f) * 2 ** shift;
		if ((b & 0x80) === 0) return { value, next: offset };
		shift += 7;
	}
}

function decodeCopyCmd(
	cmd: number,
	delta: Uint8Array,
	at: number,
): { cpOff: number; cpSize: number; next: number } {
	let cpOff = 0;
	let cpSize = 0;
	for (let bit = 0; bit < 4; bit++) {
		if ((cmd & (1 << bit)) !== 0) {
			cpOff += byteAt(delta, at++, "git delta copy truncated") * 256 ** bit;
		}
	}
	for (let bit = 0; bit < 3; bit++) {
		if ((cmd & (0x10 << bit)) !== 0) {
			cpSize += byteAt(delta, at++, "git delta copy truncated") * 256 ** bit;
		}
	}
	return { cpOff, cpSize: cpSize === 0 ? 0x10000 : cpSize, next: at };
}

interface DeltaState {
	readonly base: Uint8Array;
	readonly delta: Uint8Array;
	readonly out: Uint8Array;
	at: number;
	written: number;
}

function applyDeltaCopy(cmd: number, state: DeltaState): void {
	const cp = decodeCopyCmd(cmd, state.delta, state.at);
	state.at = cp.next;
	if (
		cp.cpOff + cp.cpSize > state.base.length ||
		state.written + cp.cpSize > state.out.length
	) {
		throw new Unfinished("git delta copy out of bounds");
	}
	state.out.set(
		state.base.subarray(cp.cpOff, cp.cpOff + cp.cpSize),
		state.written,
	);
	state.written += cp.cpSize;
}

function applyDelta(base: Uint8Array, delta: Uint8Array): Uint8Array {
	const src = readDeltaSize(delta, 0);
	if (src.value !== base.length) {
		throw new Unfinished("git delta base length mismatch");
	}
	const dst = readDeltaSize(delta, src.next);
	if (dst.value > MAX_OBJECT_SIZE) {
		throw new Unfinished("git delta target exceeds size limit");
	}
	const out = new Uint8Array(dst.value);
	const state: DeltaState = { base, delta, out, at: dst.next, written: 0 };
	while (state.at < delta.length) {
		const cmd = byteAt(delta, state.at++, "git delta truncated");
		if ((cmd & 0x80) !== 0) {
			applyDeltaCopy(cmd, state);
		} else if (cmd > 0) {
			if (state.at + cmd > delta.length || state.written + cmd > out.length) {
				throw new Unfinished("git delta insert out of bounds");
			}
			out.set(delta.subarray(state.at, state.at + cmd), state.written);
			state.at += cmd;
			state.written += cmd;
		} else {
			throw new Unfinished("git delta contains reserved opcode 0");
		}
	}
	if (state.written !== out.length) {
		throw new Unfinished("git delta output size mismatch");
	}
	return out;
}

const inflatedPackSchema = z.object({
	buffer: z.instanceof(Buffer),
	engine: z.object({
		bytesWritten: z.number().int().nonnegative(),
	}),
});

function inflatePackObject(
	pack: Uint8Array,
	offset: number,
	end: number,
	expectedSize: number,
): { data: Uint8Array; next: number } {
	let raw: unknown;
	try {
		raw = inflateSync(pack.subarray(offset, end), {
			info: true,
			maxOutputLength: MAX_OBJECT_SIZE,
		});
	} catch (e) {
		throw new Unfinished(`git pack object does not inflate: ${causeOf(e)}`);
	}
	const parsed = inflatedPackSchema.safeParse(raw);
	if (!parsed.success) {
		throw new Unfinished("git pack object inflate returned unexpected shape");
	}
	const inflated = parsed.data;
	if (inflated.buffer.length !== expectedSize) {
		throw new Unfinished("git pack object inflated to unexpected length");
	}
	return {
		data: new Uint8Array(
			inflated.buffer.buffer,
			inflated.buffer.byteOffset,
			inflated.buffer.byteLength,
		),
		next: offset + inflated.engine.bytesWritten,
	};
}

interface PackEntry {
	readonly type: number;
	readonly data: Uint8Array;
}

interface PackState {
	readonly byOffset: Map<number, PackEntry>;
	readonly bySha: Map<string, PackEntry>;
	readonly commits: Map<string, Uint8Array>;
	readonly pendingRefDeltas: {
		baseSha: string;
		delta: Uint8Array;
		at: number;
	}[];
}

function recordPackEntry(
	state: PackState,
	entryOffset: number,
	entry: PackEntry,
): void {
	const typeName = TYPE_NAMES[entry.type];
	if (!typeName) {
		throw new Unfinished(`git pack has unsupported object type ${entry.type}`);
	}
	const sha = gitObjectHash(typeName, entry.data);
	state.byOffset.set(entryOffset, entry);
	state.bySha.set(sha, entry);
	if (entry.type === OBJ_COMMIT) state.commits.set(sha, entry.data);
}

function readOnePackObject(
	pack: Uint8Array,
	offset: number,
	packEnd: number,
	state: PackState,
): number {
	const entryOffset = offset;
	const head = readPackHeader(pack, offset, packEnd);
	let at = head.next;
	if (TYPE_NAMES[head.type]) {
		const inflated = inflatePackObject(pack, at, packEnd, head.size);
		recordPackEntry(state, entryOffset, {
			type: head.type,
			data: inflated.data,
		});
		return inflated.next;
	}
	if (head.type === OBJ_OFS_DELTA) {
		const ofs = readOfsDeltaOffset(pack, at, packEnd, entryOffset);
		const inflated = inflatePackObject(pack, ofs.next, packEnd, head.size);
		const base = state.byOffset.get(entryOffset - ofs.distance);
		if (!base) {
			throw new Unfinished("git pack OFS_DELTA references unknown base");
		}
		recordPackEntry(state, entryOffset, {
			type: base.type,
			data: applyDelta(base.data, inflated.data),
		});
		return inflated.next;
	}
	if (head.type === OBJ_REF_DELTA) {
		if (at + 20 > packEnd) throw new Unfinished("git pack REF_DELTA truncated");
		const baseSha = Buffer.from(pack.subarray(at, at + 20)).toString("hex");
		at += 20;
		const inflated = inflatePackObject(pack, at, packEnd, head.size);
		const base = state.bySha.get(baseSha);
		if (base) {
			recordPackEntry(state, entryOffset, {
				type: base.type,
				data: applyDelta(base.data, inflated.data),
			});
		} else {
			state.pendingRefDeltas.push({
				baseSha,
				delta: inflated.data,
				at: entryOffset,
			});
		}
		return inflated.next;
	}
	throw new Unfinished(`git pack has unsupported object type ${head.type}`);
}

function resolveRefDeltas(state: PackState): void {
	let progressed = true;
	while (state.pendingRefDeltas.length > 0 && progressed) {
		progressed = false;
		for (let i = state.pendingRefDeltas.length - 1; i >= 0; i--) {
			const pending = state.pendingRefDeltas[i];
			if (!pending) continue;
			const base = state.bySha.get(pending.baseSha);
			if (!base) continue;
			recordPackEntry(state, pending.at, {
				type: base.type,
				data: applyDelta(base.data, pending.delta),
			});
			state.pendingRefDeltas.splice(i, 1);
			progressed = true;
		}
	}
	if (state.pendingRefDeltas.length > 0) {
		throw new Unfinished("git pack REF_DELTA references unknown base");
	}
}

export function parsePackCommits(pack: Uint8Array): Map<string, Uint8Array> {
	if (pack.length < 32) {
		throw new Unfinished("git pack is too short");
	}
	const view = new DataView(pack.buffer, pack.byteOffset, pack.byteLength);
	const magic = Buffer.from(pack.subarray(0, 4)).toString("latin1");
	const version = view.getUint32(4);
	const count = view.getUint32(8);
	if (magic !== "PACK" || version !== 2 || count === 0) {
		throw new Unfinished("the reply is not a Git PACK v2 with objects");
	}
	const packEnd = pack.length - 20;
	const expectedTrailer = createHash("sha1")
		.update(pack.subarray(0, packEnd))
		.digest();
	if (!expectedTrailer.equals(pack.subarray(packEnd))) {
		throw new Unfinished("git pack trailer checksum does not match");
	}

	const state: PackState = {
		byOffset: new Map(),
		bySha: new Map(),
		commits: new Map(),
		pendingRefDeltas: [],
	};
	let offset = 12;
	for (let i = 0; i < count; i++) {
		offset = readOnePackObject(pack, offset, packEnd, state);
	}
	resolveRefDeltas(state);
	return state.commits;
}

function parseCommitObject(
	commit: string,
	object: Uint8Array,
): { parents: string[]; release: Release | undefined } {
	const text = new TextDecoder("utf-8", { fatal: false }).decode(object);
	const sep = text.indexOf("\n\n");
	if (sep < 0) {
		throw new Unfinished(`commit ${commit} has no header separator`);
	}
	const headerLines = text.slice(0, sep).split("\n");
	const parents: string[] = [];
	for (const line of headerLines) {
		if (!line.startsWith("parent ")) continue;
		const sha = line.slice("parent ".length);
		if (!SHA_RE.test(sha)) {
			throw new Unfinished(`commit ${commit} names malformed parent ${sha}`);
		}
		parents.push(sha);
	}
	const message = text.slice(sep + 2);
	const m = MESSAGE.exec(message.endsWith("\n") ? message : `${message}\n`);
	const [, name, pcr0, pcr1, pcr2, rootfs] = m ?? [];
	const release =
		name && pcr0 && pcr1 && pcr2
			? {
					name,
					commit,
					pcrs: { pcr0, pcr1, pcr2 },
					rootfs: rootfs ?? null,
				}
			: undefined;
	return { parents, release };
}

export function walkMainCommits(
	commits: ReadonlyMap<string, Uint8Array>,
	tip: string,
): Release[] {
	if (!SHA_RE.test(tip)) {
		throw new Unfinished(`refs/heads/main is not a 40-hex commit: ${tip}`);
	}
	const releases: Release[] = [];
	const visited = new Set<string>();
	const stack = [tip];
	while (stack.length > 0) {
		const sha = stack.pop();
		if (!sha || visited.has(sha)) continue;
		const object = commits.get(sha);
		if (!object) {
			throw new Unfinished(
				`commit ${sha} on ${MAIN_BRANCH} of ${REPO} is missing from the pack`,
			);
		}
		visited.add(sha);
		const { parents, release } = parseCommitObject(sha, object);
		if (release) releases.push(release);
		for (let i = parents.length - 1; i >= 0; i--) {
			const parent = parents[i];
			if (parent) stack.push(parent);
		}
	}
	return releases;
}

async function postUploadPack(
	fetchFn: typeof fetch,
	mainSha: string,
): Promise<Uint8Array> {
	const body = [
		pktLine(`want ${mainSha} no-progress filter agent=morse-verifier\n`),
		pktLine("filter tree:0\n"),
		pktLine(null),
		pktLine("done\n"),
	].join("");
	let reply: Response;
	try {
		reply = await fetchFn(ENCLAVE_UPLOAD_PACK, {
			method: "POST",
			headers: {
				"Content-Type": "application/x-git-upload-pack-request",
				Accept: "application/x-git-upload-pack-result",
			},
			body,
			redirect: "error",
		});
	} catch (e) {
		throw new Unfinished(`${ENCLAVE_UPLOAD_PACK}: ${causeOf(e)}`);
	}
	if (reply.status !== 200) {
		throw new Unfinished(`${ENCLAVE_UPLOAD_PACK} answered ${reply.status}`);
	}
	const chunks: Uint8Array[] = [];
	let size = 0;
	const reader = reply.body?.getReader();
	try {
		for (;;) {
			const read = reader ? await reader.read() : { done: true as const };
			if (read.done) break;
			size += read.value.length;
			if (size > MAX_PACK_BODY) {
				await reader?.cancel();
				throw new Unfinished(`${ENCLAVE_UPLOAD_PACK} sent more than 16 MiB`);
			}
			chunks.push(read.value);
		}
	} catch (e) {
		if (e instanceof Unfinished) throw e;
		throw new Unfinished(`${ENCLAVE_UPLOAD_PACK}: ${causeOf(e)}`);
	}
	return concat(chunks);
}

export async function readReleases(fetchFn: typeof fetch): Promise<Release[]> {
	const refs = await get(fetchFn, ENCLAVE_REFS);
	if (refs.status !== 200) {
		throw new Unfinished(`${ENCLAVE_REFS} answered ${refs.status}`);
	}
	const tip = mainTipFromRefs(refs.body);
	if (!tip) {
		throw new Unfinished(
			`${ENCLAVE_REFS} advertises no ${MAIN_BRANCH}, so no releases`,
		);
	}
	const raw = await postUploadPack(fetchFn, tip);
	const pack = stripUploadPackPkts(raw);
	const commits = parsePackCommits(pack);
	return walkMainCommits(commits, tip);
}

/** The releases in the output of `git log -z --format=%H%n%B`, newest first. A commit whose message
 * is not a release's is left out. */
export function parseLog(log: string): Release[] {
	const releases: Release[] = [];
	for (const entry of log.split("\0")) {
		const newline = entry.indexOf("\n");
		const commit = entry.slice(0, newline);
		const message = entry.slice(newline + 1);
		const m = MESSAGE.exec(message.endsWith("\n") ? message : `${message}\n`);
		const [, name, pcr0, pcr1, pcr2, rootfs] = m ?? [];
		if (!SHA_RE.test(commit) || !name || !pcr0 || !pcr1 || !pcr2) continue;
		releases.push({
			name,
			commit,
			pcrs: { pcr0, pcr1, pcr2 },
			rootfs: rootfs ?? null,
		});
	}
	return releases;
}

/** The release `x` names, if main has it: 40 hex by its commit alone, so no commit's subject can
 * stand in for a pinned commit, and anything else by its name (a commit's subject), newest first. */
export const findRelease = (releases: readonly Release[], x: string) =>
	releases.find((r) => (SHA_RE.test(x) ? r.commit === x : r.name === x));
