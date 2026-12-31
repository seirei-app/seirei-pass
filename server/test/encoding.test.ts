import assert from "node:assert/strict";
import { test } from "node:test";
import fc from "fast-check";
import { DecodeError, decodeBase64url, encodeBase64url, utf8 } from "../src/core/bytes.ts";
import { parseJson } from "../src/core/json.ts";

test("base64url accepts exactly the canonical text", () => {
	fc.assert(
		fc.property(fc.uint8Array({ maxLength: 70 }), (bytes) => {
			const text = Buffer.from(bytes).toString("base64url");
			assert.equal(encodeBase64url(bytes), text);
			assert.deepEqual(decodeBase64url(text), new Uint8Array(bytes));
		}),
	);
	const nearlyBase64url = fc.string({ unit: fc.constantFrom(..."ABQgwEz09_-+/= \n"), maxLength: 6 });
	fc.assert(
		fc.property(nearlyBase64url, (text) => {
			const isCanonical = Buffer.from(text, "base64url").toString("base64url") === text;
			if (isCanonical) decodeBase64url(text);
			else assert.throws(() => decodeBase64url(text), DecodeError);
		}),
		{ numRuns: 2000 },
	);
	const large = new Uint8Array(1024 * 1024).fill(0xff);
	assert.deepEqual(decodeBase64url(encodeBase64url(large)), large);
});

test("JSON without escapes and duplicate keys parses to the same value", () => {
	fc.assert(
		fc.property(fc.jsonValue(), (value) => {
			const text = JSON.stringify(value);
			if (text.includes("\\")) assert.throws(() => parseJson(utf8(text)), DecodeError);
			else assert.deepEqual(parseJson(utf8(text)), JSON.parse(text));
		}),
	);
	const long = ":{},".repeat(256 * 1024);
	assert.deepEqual(parseJson(utf8(JSON.stringify({ a: long }))), { a: long });
	assert.deepEqual(
		parseJson(utf8('{"__proto__":1,"a":{"__proto__":2}}')),
		JSON.parse('{"__proto__":1,"a":{"__proto__":2}}'),
	);
});

test("JSON that is malformed or has a duplicate key is rejected", () => {
	for (const text of [
		"",
		"{",
		"{} {}",
		"\ufeff{}",
		'{"a":1,"a":1}',
		'{"a":1,"\\u0061":2}',
		'{"\\u0061":1}',
		'{"__proto__":1,"__proto__":2}',
		'[{"b":{"a":":","a":":"}}]',
		"[".repeat(1024 * 1024),
	]) {
		assert.throws(() => parseJson(utf8(text)), DecodeError, text.slice(0, 40));
	}
	assert.throws(() => parseJson(Uint8Array.of(0x22, 0xff, 0x22)), DecodeError);
	const nested = (inner: string) => utf8("[".repeat(400_000) + inner + "]".repeat(400_000));
	assert.doesNotThrow(() => parseJson(nested('{"a":1,"b":1}')));
	assert.throws(() => parseJson(nested('{"a":1,"a":1}')), DecodeError);
});
