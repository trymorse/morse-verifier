import { expect, it } from "vitest";
import {
	droppedHeader,
	plainRoute,
	SEALED_PATTERNS,
	sealsRoute,
} from "./sealed_routes.ts";
import { sealVectors } from "./testing/seal_vectors.ts";

const backendPatterns = () =>
	(sealVectors() as { sealable_patterns: string[] }).sealable_patterns;

it("seals exactly the routes the backend's worker serves sealed", () => {
	expect([...SEALED_PATTERNS].sort()).toEqual([...backendPatterns()].sort());
});

it("seals POST /v1/messages, /v1/messages/count_tokens and /v1/responses alone", () => {
	for (const path of [
		"/v1/messages",
		"/v1/messages/count_tokens",
		"/v1/responses",
	]) {
		expect(sealsRoute("POST", path), `POST ${path}`).toBe(true);
		expect(sealsRoute("GET", path), `GET ${path}`).toBe(false);
	}
});

it.each([
	["GET", "/v1/models"],
	["GET", "/v1/attestation?model=m"],
	["GET", "/v1/receipts/rcpt-1"],
	["GET", "/v1/videos/job_1"],
])("leaves %s %s, which carries no content, to the relay", (method, path) => {
	expect([plainRoute(method, path), sealsRoute(method, path)]).toEqual([
		true,
		false,
	]);
});

it.each([
	["POST", "/v1/embeddings"],
	["POST", "/v1/models"],
	["GET", "/v1/receipts"],
	["GET", "/v1/videos/job_1/content/more"],
	["POST", "/v1/chat/completions/"],
])("names %s %s neither sealed nor plain", (method, path) => {
	expect([plainRoute(method, path), sealsRoute(method, path)]).toEqual([
		false,
		false,
	]);
});

it.each([
	["authorization", true],
	["x-stainless-retry-count", true],
	["openai-organization", true],
	["x-stainless", false],
	["accept-encoding", false],
	["x-debug", false],
	["content-type", false],
])("drops the header %s before sealing: %s", (name, dropped) => {
	expect(droppedHeader(name)).toBe(dropped);
});
