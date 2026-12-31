import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, test } from "node:test";
import { Worker } from "node:worker_threads";
import fc from "fast-check";
import { Client, dataBatch } from "../conformance/client.ts";
import { temporaryDirectory } from "../conformance/server-process.ts";
import type { Head, Member, Snapshot, StoredOperation } from "../src/core/storage.ts";
import { SqliteStore } from "../src/node/sqlite.ts";
import { LastWriterWinsStore, SeqOnlyStore, TwoStepTakeStore } from "./broken-stores.ts";
import { inProcess } from "./in-process.ts";

type StoreClass = typeof SqliteStore;

const noLimits = { maxOperations: 1_000_000, maxPayloadBytes: 1_000_000_000 };
const random = (size: number): Uint8Array => new Uint8Array(randomBytes(size));
const newMember = (): Member => ({ deviceId: random(32), signingPublicKey: random(32), revoked: false });
const newOperations = (afterSeq: number, count: number): StoredOperation[] =>
	Array.from({ length: count }, (_, index) => ({
		seq: afterSeq + 1 + index,
		hash: random(32),
		header: random(131),
		signature: random(64),
		payload: random(16),
	}));

/** What the store must return for a vault. */
type Model = { vaultId: Uint8Array; operations: StoredOperation[]; members: Member[] };

const headAt = (model: Model, index: number): Head => {
	const operation = model.operations.at(index);
	assert.ok(operation);
	return { seq: operation.seq, hash: operation.hash };
};

async function createModel(store: SqliteStore): Promise<Model> {
	const model = { vaultId: random(16), operations: newOperations(0, 1), members: [newMember()] };
	const [genesis] = model.operations;
	assert.ok(genesis);
	assert.equal(await store.createVault(model.vaultId, genesis, model.members), "created");
	return model;
}

const byDevice = (members: Member[]): Member[] =>
	members.toSorted((a, b) => Buffer.compare(a.deviceId, b.deviceId));

async function assertMatches(store: SqliteStore, model: Model): Promise<void> {
	const snapshot = await store.readSnapshot(model.vaultId, 0, noLimits);
	assert.ok(snapshot);
	const expected: Snapshot = {
		head: headAt(model, -1),
		members: byDevice(model.members),
		operations: model.operations,
		headStatements: [],
	};
	assert.deepEqual({ ...snapshot, members: byDevice(snapshot.members) }, expected);
}

const appendStep = fc.record({
	vault: fc.nat(1),
	expected: fc.constantFrom("current", "wrong hash", "older", "newer"),
	size: fc.integer({ min: 1, max: 3 }),
});

/**
 * After every append, a read returns exactly what was committed: contiguous, unchanged, and nothing
 * from a failed swap or another vault. If this breaks, a vault loses data or its clients freeze.
 */
const historyProperty = (Store: StoreClass) =>
	fc.asyncProperty(fc.array(appendStep, { minLength: 1, maxLength: 12 }), async (steps) => {
		const store = new Store(":memory:", Date.now);
		const models = [await createModel(store), await createModel(store)];
		for (const { vault, expected, size } of steps) {
			const model = models[vault];
			assert.ok(model);
			const current = headAt(model, -1);
			const head = {
				current,
				"wrong hash": { seq: current.seq, hash: random(32) },
				older: headAt(model, Math.max(0, model.operations.length - 2)),
				newer: { seq: current.seq + 1, hash: current.hash },
			}[expected];
			const matches = head.seq === current.seq && head.hash === current.hash;
			const operations = newOperations(head.seq, size);
			const change = { added: [newMember()], revoked: [] };
			const result = await store.append(model.vaultId, head, operations, change);
			assert.equal(result, matches ? "committed" : "head_mismatch");
			if (matches) {
				model.operations.push(...operations);
				model.members.push(...change.added);
			}
			for (const each of models) await assertMatches(store, each);
		}
		store.close();
	});

/** Of concurrent appends with one expected head, one commits. If not, the log forks. */
const oneWinnerProperty = (Store: StoreClass) =>
	fc.asyncProperty(
		fc.array(fc.integer({ min: 1, max: 3 }), { minLength: 2, maxLength: 8 }),
		async (sizes) => {
			const store = new Store(":memory:", Date.now);
			const model = await createModel(store);
			const results = await Promise.all(
				sizes.map((size) =>
					store.append(model.vaultId, headAt(model, -1), newOperations(1, size), { added: [], revoked: [] }),
				),
			);
			assert.equal(results.filter((result) => result === "committed").length, 1);
			store.close();
		},
	);

/** The same property through the whole server, whose steps interleave at every `await`. */
const oneWinnerOverApiProperty = (Store: StoreClass) =>
	fc.asyncProperty(
		fc.array(fc.integer({ min: 1, max: 3 }), { minLength: 2, maxLength: 8 }),
		async (sizes) => {
			const store = new Store(":memory:", Date.now);
			const client = new Client((await inProcess(store)).target);
			const { device, token, log } = await client.newVault();
			const replies = await Promise.all(
				sizes.map((size) => client.append(token, log, dataBatch(log, device, ...Array(size).fill(8)))),
			);
			assert.deepEqual(replies.map(({ status }) => status).sort(), [
				201,
				...Array(sizes.length - 1).fill(409),
			]);
			store.close();
		},
	);

/** `take` gives a value to one caller. If not, a recorded login works twice. */
const singleUseProperty = (Store: StoreClass) =>
	fc.asyncProperty(fc.integer({ min: 2, max: 8 }), async (callers) => {
		const store = new Store(":memory:", Date.now);
		const [key, value] = [random(33), random(32)];
		const expiresAt = Math.floor(Date.now() / 1000) + 60;
		assert.equal(await store.put(key, value, expiresAt), "stored");
		assert.equal(await store.put(key, value, expiresAt), "exists");
		const taken = await Promise.all(Array.from({ length: callers }, () => store.take(key)));
		assert.deepEqual(
			taken.filter((result) => result !== null),
			[value],
		);
		assert.equal(await store.get(key), null);
		store.close();
	});

/** The property holds for the real store, and each broken store is caught by an assertion. */
function describeProperty<T>(
	name: string,
	property: (Store: StoreClass) => fc.IAsyncProperty<T>,
	brokenStores: StoreClass[],
): void {
	test(`${name}: SqliteStore holds`, () => fc.assert(property(SqliteStore), { numRuns: 50 }));
	for (const Store of brokenStores) {
		test(`${name}: ${Store.name} fails`, async () => {
			const result = await fc.check(property(Store), { numRuns: 50 });
			assert.ok(result.failed);
			assert.ok(result.errorInstance instanceof assert.AssertionError, String(result.errorInstance));
		});
	}
}

describe("storage properties", { concurrency: true }, () => {
	describeProperty("history", historyProperty, [SeqOnlyStore, LastWriterWinsStore]);
	describeProperty("one winner", oneWinnerProperty, [LastWriterWinsStore]);
	describeProperty("one winner over the API", oneWinnerOverApiProperty, [LastWriterWinsStore]);
	describeProperty("single use", singleUseProperty, [TwoStepTakeStore]);
});

test("a revocation and a head statement stay in their vault", async () => {
	const store = new SqliteStore(":memory:", Date.now);
	const shared = newMember();
	const [first, second] = [await createModel(store), await createModel(store)];
	for (const { vaultId, operations } of [first, second]) {
		const [added] = newOperations(1, 1);
		assert.ok(added);
		await store.append(vaultId, headAt({ vaultId, operations, members: [] }, -1), [added], {
			added: [shared],
			revoked: [],
		});
		operations.push(added);
	}
	await store.putHeadStatement(first.vaultId, shared.deviceId, 1, random(162));
	const change = { added: [], revoked: [shared.deviceId] };
	await store.append(first.vaultId, headAt(first, -1), newOperations(2, 1), change);
	const read = async ({ vaultId }: Model) => {
		const snapshot = await store.readSnapshot(vaultId, 0, noLimits);
		const member = snapshot?.members.find(({ deviceId }) => Buffer.compare(deviceId, shared.deviceId) === 0);
		return [member?.revoked, snapshot?.headStatements.length];
	};
	assert.deepEqual(
		[await read(first), await read(second)],
		[
			[true, 1],
			[false, 0],
		],
	);
	store.close();
});

test("a snapshot is from one point in time while another connection appends", async () => {
	const directory = temporaryDirectory();
	const path = join(directory.path, "sync.sqlite");
	const store = new SqliteStore(path, Date.now);
	const { vaultId } = await createModel(store);
	const writer = new Worker(new URL("./append-worker.ts", import.meta.url), {
		workerData: { path, vaultId },
	});
	try {
		for (let seen = 1; seen < 300; ) {
			const snapshot = await store.readSnapshot(vaultId, seen - 1, noLimits);
			assert.ok(snapshot);
			assert.equal(snapshot.operations.at(-1)?.seq, snapshot.head.seq);
			seen = snapshot.head.seq;
		}
	} finally {
		await writer.terminate();
		store.close();
		directory.remove();
	}
});

test("SQLite waits for the disk before a commit returns", () => {
	class Inspected extends SqliteStore {
		pragma = (name: string) => Object.values(this.db.prepare(`PRAGMA ${name}`).get() ?? {})[0];
	}
	const directory = temporaryDirectory();
	const store = new Inspected(join(directory.path, "sync.sqlite"), Date.now);
	const FULL = 2;
	assert.deepEqual(["journal_mode", "synchronous", "fullfsync"].map(store.pragma), ["wal", FULL, 1]);
	store.close();
	directory.remove();
});

test("an expired value is gone at the second it expires", async () => {
	let now = 100_000;
	const store = new SqliteStore(":memory:", () => now);
	const [first, second] = [random(33), random(33)];
	await store.put(first, random(32), 101);
	await store.put(second, random(32), 101);
	now = 100_999;
	assert.ok(await store.get(first));
	now = 101_000;
	assert.equal(await store.get(first), null);
	assert.equal(await store.take(first), null);
	assert.equal(await store.put(second, random(32), 102), "stored");
});

test("the database file refuses changes to stored operations and unknown versions", async () => {
	const directory = temporaryDirectory();
	const path = join(directory.path, "sync.sqlite");
	const store = new SqliteStore(path, Date.now);
	const model = await createModel(store);
	store.close();

	const database = new DatabaseSync(path);
	assert.throws(() => database.exec("UPDATE operations SET payload = x'00'"), /ST-6/);
	assert.throws(() => database.exec("DELETE FROM operations"), /ST-6/);
	const reopened = new SqliteStore(path, Date.now);
	await assertMatches(reopened, model);
	reopened.close();
	database.exec("PRAGMA user_version = 2");
	database.close();
	assert.throws(() => new SqliteStore(path, Date.now), /unknown schema version/);
	directory.remove();
});
