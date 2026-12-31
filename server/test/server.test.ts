import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import {
	advance,
	Client,
	dataBatch,
	deviceAddPayload,
	epochChangePayload,
	newDevice,
	operation,
} from "../conformance/client.ts";
import { temporaryDirectory } from "../conformance/server-process.ts";
import { type Context, suite } from "../conformance/suite.ts";
import { ConfigError, readConfig } from "../src/node/config.ts";
import { createRateLimiter } from "../src/node/rate-limiter.ts";
import { SqliteStore } from "../src/node/sqlite.ts";
import { LastWriterWinsStore } from "./broken-stores.ts";
import { inProcess } from "./in-process.ts";

test("the Compare-and-swap group detects a store without compare-and-swap", async () => {
	const check = suite["Compare-and-swap"]["50 concurrent appends with one expected head"];
	assert.ok(check);
	const contextFor = async (store: SqliteStore): Promise<Context> => {
		const { target } = await inProcess(store);
		const server = { target, output: () => "", stop: async () => {} };
		return { server, shortLived: server };
	};
	await check(await contextFor(new SqliteStore(":memory:", Date.now)));
	const broken = await contextFor(new LastWriterWinsStore(":memory:", Date.now));
	await assert.rejects(check(broken), assert.AssertionError);
});

test("an append that loses the swap to a revocation gets device_revoked", async () => {
	let beforeAppend: (() => Promise<unknown>) | null = null;
	class RacingStore extends SqliteStore {
		override async append(...args: Parameters<SqliteStore["append"]>) {
			const race = beforeAppend;
			beforeAppend = null;
			await race?.();
			return super.append(...args);
		}
	}
	const client = new Client((await inProcess(new RacingStore(":memory:", Date.now))).target);
	const { device, token, log: start } = await client.newVault();
	const other = newDevice();
	const added = operation(start, device, 3, deviceAddPayload(other.publicKey, 1));
	await client.append(token, start, [added]);
	const log = advance(start, added);
	const revocation = operation(log, device, 4, epochChangePayload([other], [device]));
	beforeAppend = () => client.append(token, log, [revocation]);
	const reply = await client.append(await client.session(other), log, dataBatch(log, other, 8));
	assert.deepEqual([reply.status, reply.body["code"]], [403, "device_revoked"]);
});

test("the database file holds the hash of a session token and not the token", async () => {
	const directory = temporaryDirectory();
	const store = new SqliteStore(join(directory.path, "sync.sqlite"), Date.now);
	const device = newDevice();
	const token = await new Client((await inProcess(store)).target).session(device);
	const files = readdirSync(directory.path).map((name) => readFileSync(join(directory.path, name)));
	const stored = Buffer.concat(files);
	assert.ok(stored.includes(device.id));
	assert.ok(!stored.includes(token) && !stored.includes(Buffer.from(token, "base64url")));
	store.close();
	directory.remove();
});

test("a storage failure is 503, and its message stays out of the report", async () => {
	class FailingStore extends SqliteStore {
		override async append(): Promise<never> {
			throw new RangeError("quotes stored data");
		}
	}
	const { target, reports } = await inProcess(new FailingStore(":memory:", Date.now));
	const client = new Client(target);
	const { device, token, log } = await client.newVault();
	const reply = await client.append(token, log, dataBatch(log, device, 8));
	assert.deepEqual([reply.status, reply.body["code"]], [503, "unavailable"]);
	assert.deepEqual(reports.at(-1), {
		route: "POST /v1/vaults/{vault_id}/operations",
		status: 503,
		code: "unavailable",
		fault: "RangeError",
	});
});

test("authentication requests over the rate limit get 429 until the window ends", async () => {
	let now = 0;
	const limiter = createRateLimiter(2, () => now);
	const client = new Client((await inProcess(new SqliteStore(":memory:", Date.now), limiter)).target);
	const { id } = newDevice();
	const device = newDevice();
	const { status, body } = await client.challenge(device.id);
	assert.equal(status, 201);
	assert.equal((await client.answer(device, String(body["challenge"]))).status, 201);
	assert.equal((await client.answer(device, String(body["challenge"]))).status, 429);
	now = 30_000;
	const limited = await client.challenge(id);
	assert.deepEqual([limited.status, limited.body["code"]], [429, "rate_limited"]);
	assert.equal(limited.headers.get("Retry-After"), "30");
	assert.equal(await limiter.hit("another address"), null);
	now = 60_000;
	assert.equal((await client.challenge(id)).status, 201);
});

test("the configuration needs an origin and an explicit choice of admission", async () => {
	const SEIREI_SYNC_ORIGIN = "https://sync.example.test";
	const SEIREI_SYNC_ADMISSION_TOKEN = "Z".repeat(22);
	const good = { SEIREI_SYNC_ORIGIN, SEIREI_SYNC_ADMISSION_TOKEN };
	assert.equal((await readConfig(good)).admission.kind, "token");
	assert.equal(
		(await readConfig({ SEIREI_SYNC_ORIGIN, SEIREI_SYNC_OPEN_ADMISSION: "true" })).admission.kind,
		"open",
	);
	for (const bad of [
		{ SEIREI_SYNC_ORIGIN },
		{ SEIREI_SYNC_ADMISSION_TOKEN },
		{ ...good, SEIREI_SYNC_OPEN_ADMISSION: "true" },
		{ SEIREI_SYNC_ORIGIN, SEIREI_SYNC_OPEN_ADMISSION: "yes" },
		{ ...good, SEIREI_SYNC_ORIGIN: "https://sync.example.test/" },
		{ ...good, SEIREI_SYNC_ORIGIN: "https://sync.example.test:443" },
		{ ...good, SEIREI_SYNC_ORIGIN: "ftp://sync.example.test" },
		{ ...good, SEIREI_SYNC_ADMISSION_TOKEN: "" },
		{ ...good, SEIREI_SYNC_ADMISSION_TOKEN: "Z".repeat(21) },
		{ ...good, SEIREI_SYNC_ADMISSION_TOKEN: "a".repeat(31) },
		{ ...good, SEIREI_SYNC_DATABASE: "" },
		{ ...good, SEIREI_SYNC_HOST: "" },
		{ ...good, SEIREI_SYNC_CHALLENGE_TTL: "61" },
		{ ...good, SEIREI_SYNC_SESSION_TTL: "901" },
	]) {
		await assert.rejects(readConfig(bad), (error) => {
			assert.ok(error instanceof ConfigError, JSON.stringify(bad));
			// The message goes to stderr, so it must not quote a token.
			const token = "SEIREI_SYNC_ADMISSION_TOKEN" in bad ? bad.SEIREI_SYNC_ADMISSION_TOKEN : "";
			return token === "" || !error.message.includes(token);
		});
	}
});
