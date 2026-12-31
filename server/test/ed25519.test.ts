import assert from "node:assert/strict";
import { test } from "node:test";
import { isDeepStrictEqual } from "node:util";
import type { Bytes } from "../src/core/bytes.ts";
import {
	D,
	decodePoint,
	isIdentity,
	isValidPublicKey,
	L,
	multiply,
	SMALL_ORDER_ENCODINGS,
	SQRT_MINUS_1,
	trustStoredPublicKey,
	verifySignature,
} from "../src/core/ed25519.ts";
import { runVectors, type Verifier } from "./vector-runner.ts";

const P = 2n ** 255n - 19n;
const hex = (text: string): Bytes => new Uint8Array(Buffer.from(text, "hex"));
const encode = (y: bigint, sign: bigint): string =>
	Buffer.from((y | (sign << 255n)).toString(16).padStart(64, "0"), "hex")
		.reverse()
		.toString("hex");

const serverRule: Verifier = {
	isValidKey: isValidPublicKey,
	verify: async (key, message, signature) =>
		isValidPublicKey(key) && (await verifySignature(key, message, signature)),
};

test("the curve constants satisfy their definitions", () => {
	assert.equal((D * 121666n + 121665n) % P, 0n);
	assert.equal((SQRT_MINUS_1 * SQRT_MINUS_1 + 1n) % P, 0n);
	const base = decodePoint(hex(`58${"66".repeat(31)}`));
	assert.ok(base);
	assert.equal((base.Y * 5n) % P, 4n);
	assert.ok(isIdentity(multiply(L, base)));
	assert.ok(!isIdentity(multiply(8n, base)));
});

test("the small-order list holds every encoding of the eight small-order points", () => {
	const points = [...SMALL_ORDER_ENCODINGS].flatMap((encoding) => decodePoint(hex(encoding)) ?? []);
	assert.equal(points.length, 8);
	const encodings = points.flatMap((point) => {
		assert.ok(isIdentity(multiply(8n, point)));
		const signs = point.X === 0n ? [0n, 1n] : [point.X & 1n];
		const values = [point.Y, point.Y + P].filter((y) => y < 2n ** 255n);
		return values.flatMap((y) => signs.map((sign) => encode(y, sign)));
	});
	assert.deepEqual(new Set(encodings), SMALL_ORDER_ENCODINGS);
});

test("every test vector gives the expected result", async () => {
	const results = await runVectors(serverRule);
	const groups = new Set(results.map(({ id }) => id.slice(0, 5)));
	const required = Array.from({ length: 15 }, (_, index) => `ed-${String(index + 1).padStart(2, "0")}`);
	assert.deepEqual([...groups].sort(), required);
	for (const { id, expected, actual } of results) assert.deepEqual(actual, expected, id);
});

test("the vectors detect a key check without K4", async () => {
	const results = await runVectors({
		isValidKey: (key) => decodePoint(key) !== null,
		verify: async (key, message, signature) =>
			key.length === 32 && (await verifySignature(trustStoredPublicKey(key), message, signature)),
	});
	const wrong = results.filter(({ expected, actual }) => !isDeepStrictEqual(actual, expected));
	const accepted = wrong.filter(({ actual }) => "signature_valid" in actual && actual.signature_valid);
	const groups = new Set(accepted.map(({ id }) => id.slice(0, 5)));
	assert.ok(groups.has("ed-09") && groups.has("ed-11"), [...groups].join());
});
