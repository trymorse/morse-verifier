import { existsSync, readFileSync } from "node:fs";

// why: the standalone export has no server folder, so verifier-export.sh stages the backend's vectors at
// src/testdata/seal_vectors.json and this reads that copy when the monorepo path is absent.
const inRepo = new URL(
	"../../../../../server/internal/seal/testdata/vectors.json",
	import.meta.url,
);
const staged = new URL("../testdata/seal_vectors.json", import.meta.url);

export const sealVectors = (): unknown =>
	JSON.parse(readFileSync(existsSync(inRepo) ? inRepo : staged, "utf8"));
