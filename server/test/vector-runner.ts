import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import type { Bytes } from "../src/core/bytes.ts";

export type Verifier = {
	isValidKey: (key: Bytes) => boolean;
	verify: (key: Bytes, message: Bytes, signature: Bytes) => Promise<boolean>;
};

const directory = new URL("../../docs/specs/test-vectors/", import.meta.url);

/** The vault format never reaches the server, so vault/vector_tests.blood runs these groups. */
const vaultGroups = [
	"account",
	"account-pairing",
	"device-key",
	"extension-pairing",
	"head",
	"item",
	"item-version",
	"kdf",
	"keyset",
	"manifest",
	"manifest-agent-extension",
	"padding",
	"password",
	"sealed-box",
	"secret-key",
	"secret-key-file",
	"vault-key",
];

export function assertFields(value: object, ...fields: string[]): void {
	assert.deepEqual(Object.keys(value).sort(), fields.sort());
}

export function decodeHex(value: unknown): Bytes {
	assert.ok(typeof value === "string" && /^(?:[\da-f]{2})*$/.test(value));
	return new Uint8Array(Buffer.from(value, "hex"));
}

export type VectorGroup = "ed25519-verify" | "head-statement" | "operation-header";

/** Reads the cases of one file. An unknown file or field is a failure. */
export function readCases(group: VectorGroup) {
	const syncGroups: VectorGroup[] = ["ed25519-verify", "head-statement", "operation-header"];
	assert.deepEqual(
		readdirSync(directory).sort(),
		["README.md", ...[...syncGroups, ...vaultGroups].map((name) => `${name}.json`)].sort(),
	);
	const file = JSON.parse(readFileSync(new URL(`${group}.json`, directory), "utf8"));
	assertFields(file, "schema", "format_version", "group", "cases");
	assert.deepEqual([file.schema, file.format_version, file.group], [1, 1, group]);
	assert.equal(new Set(file.cases.map(({ id }: { id: string }) => id)).size, file.cases.length);
	return file.cases;
}

/** Runs every Ed25519 case. An unknown operation or field is a failure. */
export async function runVectors(verifier: Verifier) {
	const results: { id: string; expected: object; actual: object }[] = [];
	for (const vector of readCases("ed25519-verify")) {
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
	return results;
}
