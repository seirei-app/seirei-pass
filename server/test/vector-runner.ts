import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import type { Bytes } from "../src/core/bytes.ts";

export type Verifier = {
	isValidKey: (key: Bytes) => boolean;
	verify: (key: Bytes, message: Bytes, signature: Bytes) => Promise<boolean>;
};

const directory = new URL("../../docs/specs/test-vectors/", import.meta.url);

function assertFields(value: object, ...fields: string[]): void {
	assert.deepEqual(Object.keys(value).sort(), fields.sort());
}

function decodeHex(value: unknown): Bytes {
	assert.ok(typeof value === "string" && /^(?:[\da-f]{2})*$/.test(value));
	return new Uint8Array(Buffer.from(value, "hex"));
}

/** Runs every case of every file. An unknown file, operation, or field is a failure. */
export async function runVectors(verifier: Verifier) {
	assert.deepEqual(readdirSync(directory).sort(), ["README.md", "ed25519-verify.json"]);
	const file = JSON.parse(readFileSync(new URL("ed25519-verify.json", directory), "utf8"));
	assertFields(file, "schema", "format_version", "group", "cases");
	assert.deepEqual([file.schema, file.format_version, file.group], [1, 1, "ed25519-verify"]);

	const results: { id: string; expected: object; actual: object }[] = [];
	for (const vector of file.cases) {
		assertFields(vector, "id", "comment", "section", "operation", "input", "output");
		const { id, operation, input, output: expected } = vector;
		switch (operation) {
			case "ed25519_check_key": {
				assertFields(input, "public_key");
				const actual = { key_valid: verifier.isValidKey(decodeHex(input.public_key)) };
				results.push({ id, expected, actual });
				break;
			}
			case "ed25519_verify": {
				assertFields(input, "public_key", "message", "signature");
				const key = decodeHex(input.public_key);
				const actual = {
					key_valid: verifier.isValidKey(key),
					signature_valid: await verifier.verify(key, decodeHex(input.message), decodeHex(input.signature)),
				};
				results.push({ id, expected, actual });
				break;
			}
			default:
				assert.fail(`Unknown operation in ${id}`);
		}
	}
	assert.equal(new Set(results.map(({ id }) => id)).size, results.length);
	return results;
}
