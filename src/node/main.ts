// The command line: reads the arguments, prints each step verify() decides as it decides it, in
// plain text, and returns the exit code.
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { type PinnedImage, parseEnclavePins, UnpinnedError } from "../pins.ts";
import {
	canonicalJson,
	MorseReceiptError,
	type VerifiedMorseReceiptBundle,
	verifyMorseReceiptBundle,
} from "../receipt.ts";
import { AttestationRefusal } from "../refusal.ts";
import { verifySignedList } from "./signed_list.ts";
import {
	DEFAULT_HOST,
	type Step,
	type VerifyOptions,
	verify,
} from "./verify.ts";

const LABEL = 13;
const WIDTH = 80;
const HOST = /^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/;

export const USAGE = `Usage: npx @askmorse/verify [host] [--release <name|commit>] [--rebuild]
       npx @askmorse/verify --receipt <bundle.json> [options]

Checks that the enclaves <host> lists (default ${DEFAULT_HOST}) run an
image AWS Nitro signed for, that Morse's signed list allows, and whose source
is a commit on main of github.com/trymorse/morse-enclave.

  --release <x>          every enclave must run this release: a commit subject
                         such as v2026.11.4-pins-23c1570, or its 40-hex commit
  --rebuild              build each image here from its commit with Docker,
                         and compare its PCRs with the attested ones
  --receipt <file>       verify a saved offline Morse enclave receipt bundle
  --env <prod|dev>       expected environment for --receipt (default prod)
  --pins <file>          enclave_pins.json to check Nitro PCRs against
  --request-sha256 <h>   optional expected SHA-256 hex of inner request bytes
  --response-sha256 <h>  optional expected SHA-256 hex of inner response bytes
  --nonce <str>          optional expected request nonce or sha256(hpke_enc)
  --allow-stand-in       allow dev stand-in key attestation documents
  --version              print this verifier's version
  --help                 print this

Exit 0: every check passed. 1: a check failed; don't send anything.
2: it could not finish, so nothing is proven.`;

/** This package's version: 0.0.0 in its source, the release's in what npm ships. */
const version = (): string =>
	(
		JSON.parse(
			readFileSync(new URL("../../package.json", import.meta.url), "utf8"),
		) as { version: string }
	).version;

/** `text` in lines of at most `width` characters where its words allow, broken at spaces. */
export function wrap(text: string, width: number): string[] {
	const lines: string[] = [];
	let line = "";
	for (const word of text.split(" ")) {
		if (line && line.length + 1 + word.length > width) {
			lines.push(line);
			line = word;
		} else line = line ? `${line} ${word}` : word;
	}
	return [...lines, line];
}

/** `text` with each control character but a newline, and each bidi control, written as `\u{1b}`,
 * so nothing a document, a commit, or a program's log carries can move the cursor, hide a line, or
 * reorder one. */
export const shown = (text: string) =>
	text.replace(/[\p{Cc}\u202A-\u202E\u2066-\u2069]/gu, (c) =>
		c === "\n" ? c : `\\u{${c.charCodeAt(0).toString(16)}}`,
	);

/** A step as printed: its label in a 13-character column unless the step before had the same one
 * and this one neither failed nor stopped, and its text shown and wrapped to 80 characters. */
export function formatStep(step: Step, previous = ""): string[] {
	const showLabel =
		step.label !== previous ||
		step.status === "failed" ||
		step.status === "unfinished";
	return step.lines.flatMap((line, i) =>
		wrap(shown(line), WIDTH - LABEL).map(
			(part, j) =>
				(showLabel && i === 0 && j === 0 ? step.label : "").padEnd(LABEL) +
				part,
		),
	);
}

export interface Io {
	readonly out?: (text: string) => void;
	readonly err?: (text: string) => void;
}

export async function main(
	argv: readonly string[],
	options: Omit<VerifyOptions, "release" | "rebuild" | "onStep"> & Io = {},
): Promise<number> {
	const out = options.out ?? ((t: string) => process.stdout.write(t));
	const err = options.err ?? ((t: string) => process.stderr.write(t));
	let args: ReturnType<typeof parse>;
	try {
		args = parse(argv);
	} catch (e) {
		err(`${(e as Error).message}\n\n${USAGE}\n`);
		return 2;
	}
	if (args.values.help) {
		out(`${USAGE}\n`);
		return 0;
	}
	if (args.values.version) {
		out(`${version()}\n`);
		return 0;
	}
	if (args.values.receipt) {
		return verifyReceiptCli(args.values, { out, err, root: options.root });
	}
	const [host = options.host ?? DEFAULT_HOST, ...extra] = args.positionals;
	if (extra.length > 0 || !HOST.test(host)) {
		err(`Name one host, such as ${DEFAULT_HOST}.\n\n${USAGE}\n`);
		return 2;
	}

	out(`@askmorse/verify ${version()}\nChecking the enclaves ${host} lists\n\n`);
	let previous = "";
	const report = await verify({
		...options,
		host,
		release: args.values.release,
		rebuild: args.values.rebuild,
		onStep: (step) => {
			out(`${formatStep(step, previous).join("\n")}\n`);
			previous = step.label;
		},
	});
	out(
		`${previous ? "\n" : ""}${report.verdict.flatMap((line) => wrap(shown(line), WIDTH)).join("\n")}\n`,
	);
	return report.exitCode;
}

const parse = (argv: readonly string[]) =>
	parseArgs({
		args: [...argv],
		allowPositionals: true,
		options: {
			release: { type: "string" },
			rebuild: { type: "boolean", default: false },
			receipt: { type: "string" },
			env: { type: "string" },
			pins: { type: "string" },
			"request-sha256": { type: "string" },
			"response-sha256": { type: "string" },
			nonce: { type: "string" },
			"allow-stand-in": { type: "boolean", default: false },
			help: { type: "boolean", short: "h", default: false },
			version: { type: "boolean", default: false },
		},
	});

const messageOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

type Values = ReturnType<typeof parse>["values"];
type ReceiptIo = Required<Io> & { readonly root?: VerifyOptions["root"] };

type Read<T> =
	| { readonly kind: "read"; readonly value: T }
	| { readonly kind: "stopped"; readonly code: 1 | 2 };

const read = <T>(value: T): Read<T> => ({ kind: "read", value });
const stopped = (code: 1 | 2): Read<never> => ({ kind: "stopped", code });

interface BundleHead {
	readonly receipt?: { readonly issued_at?: number };
	readonly enclave_statement?: {
		readonly statement?: unknown;
		readonly bundle?: unknown;
	};
}

async function verifyReceiptCli(
	values: Values,
	io: ReceiptIo,
): Promise<number> {
	const file = values.receipt ?? "";
	const inputs = receiptInputs(file, values, io);
	if (inputs.kind === "stopped") return inputs.code;
	const { raw, pins } = inputs.value;
	io.out(
		`@askmorse/verify ${version()}\nVerifying offline enclave receipt ${shown(file)}\n\n`,
	);
	try {
		const verified = await verifyMorseReceiptBundle(raw, {
			environment: values.env ?? "prod",
			...(io.root && { root: io.root }),
			...(pins && { pins }),
			allowStandIn: values["allow-stand-in"],
			checkFreshness: false,
			expected: expectedOf(values),
		});
		let prev = "";
		for (const step of receiptSteps(verified)) {
			io.out(`${formatStep(step, prev).join("\n")}\n`);
			prev = step.label;
		}
		io.out(
			`\nVerified: Morse enclave receipt ${verified.receipt.receipt_id} passed all offline cryptographic checks.\n`,
		);
		return 0;
	} catch (e) {
		const msg = messageOf(e);
		const isCheckFailure =
			e instanceof MorseReceiptError ||
			e instanceof AttestationRefusal ||
			e instanceof UnpinnedError;
		io.out(
			`${formatStep({ label: "Failed", status: "failed", lines: [msg] }).join("\n")}\n\nFailed at Receipt: ${shown(msg)}\n`,
		);
		return isCheckFailure ? 1 : 2;
	}
}

function receiptInputs(
	file: string,
	values: Values,
	io: ReceiptIo,
): Read<{ raw: string; pins: readonly PinnedImage[] | undefined }> {
	let raw: string;
	try {
		raw = readFileSync(file, "utf8");
	} catch (e) {
		io.err(`Could not read receipt bundle ${file}: ${messageOf(e)}\n`);
		return stopped(2);
	}
	const given = pinsFile(values.pins, io);
	if (given.kind === "stopped") return given;
	let head: BundleHead;
	try {
		head = JSON.parse(raw) as BundleHead;
	} catch (e) {
		io.err(`Receipt bundle ${file} is not valid JSON: ${messageOf(e)}\n`);
		return stopped(2);
	}
	const pins = given.value ? given : signedPins(head, io);
	if (pins.kind === "stopped") return pins;
	if (!pins.value && !values["allow-stand-in"]) {
		io.err(
			"No --pins file and no signed enclave_statement in bundle; pass --pins <file> to verify Nitro PCRs.\n",
		);
		return stopped(2);
	}
	return read({ raw, pins: pins.value });
}

function pinsFile(
	path: string | undefined,
	io: ReceiptIo,
): Read<readonly PinnedImage[] | undefined> {
	if (!path) return read(undefined);
	try {
		return read(parseEnclavePins(JSON.parse(readFileSync(path, "utf8"))));
	} catch (e) {
		io.err(`Could not read pins file ${path}: ${messageOf(e)}\n`);
		return stopped(2);
	}
}

function signedPins(
	head: BundleHead,
	io: ReceiptIo,
): Read<readonly PinnedImage[] | undefined> {
	const signed = head.enclave_statement;
	if (!signed?.statement || !signed.bundle) return read(undefined);
	try {
		const atMs =
			typeof head.receipt?.issued_at === "number"
				? head.receipt.issued_at * 1000
				: Date.now();
		const list = verifySignedList(
			{
				name: "bundle",
				commit: "offline",
				statement: new TextEncoder().encode(
					typeof signed.statement === "string"
						? signed.statement
						: canonicalJson(signed.statement),
				),
				bundle: signed.bundle,
			},
			atMs,
		);
		const builtAt = new Date(Date.parse(list.time)).toISOString();
		return read(
			list.images.map((img) => ({
				version: `signed-${list.sequence}`,
				environment: "prod",
				pcr0: img.pcr0,
				pcr1: img.pcr1,
				pcr2: img.pcr2,
				built_at: builtAt,
				revoked: img.revoked,
			})),
		);
	} catch (e) {
		const msg = messageOf(e);
		io.out(
			`${formatStep({ label: "Failed", status: "failed", lines: [`enclave_statement failed Sigstore check: ${msg}`] }).join("\n")}\n\nFailed at Allowed: ${shown(msg)}\n`,
		);
		return stopped(1);
	}
}

const expectedOf = (values: Values) => ({
	...(values["request-sha256"] && {
		requestSha256: values["request-sha256"],
	}),
	...(values["response-sha256"] && {
		responseSha256: values["response-sha256"],
	}),
	...(values.nonce && { nonce: values.nonce }),
});

function receiptSteps({
	receipt,
	key,
}: VerifiedMorseReceiptBundle): readonly Step[] {
	const steps: Step[] = [
		{
			label: "Key",
			status: "passed",
			lines: [
				key.standIn
					? `Dev stand-in key ${key.keyId} (not Nitro hardware)`
					: `AWS Nitro NSM nonce-bound Ed25519 key ${key.keyId} (PCR0 ${key.pcr0?.slice(0, 16)}...)`,
			],
		},
		{
			label: "Receipt",
			status: "passed",
			lines: [
				`${receipt.receipt_id} (${receipt.environment}, ${receipt.request.transport} ${receipt.request.dialect})`,
				`Request SHA-256: ${receipt.request.body_sha256}`,
				`Response SHA-256: ${receipt.response.body_sha256}`,
			],
		},
		{
			label: "Route",
			status: "passed",
			lines: [
				`${receipt.route.model} on tier ${receipt.route.tier} via ${receipt.route.endpoint}`,
				receipt.privacy_veil.applied
					? `Privacy Veil applied (${receipt.privacy_veil.entities_masked} entities masked)`
					: "Privacy Veil not applied",
			],
		},
	];
	if (!receipt.upstream) return steps;
	const upParts = [
		`transport=${receipt.upstream.transport}`,
		receipt.upstream.attester ? `attester=${receipt.upstream.attester}` : "",
		receipt.upstream.vendor_receipt_id
			? `vendor_receipt=${receipt.upstream.vendor_receipt_id}`
			: "",
	].filter(Boolean);
	return [
		...steps,
		{ label: "Upstream", status: "passed", lines: [upParts.join(", ")] },
	];
}
