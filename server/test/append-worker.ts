// Appends to one vault without a pause, from its own connection, until the test stops it.
import { randomBytes } from "node:crypto";
import { workerData } from "node:worker_threads";
import { SqliteStore } from "../src/node/sqlite.ts";

const { path, vaultId } = workerData;
const store = new SqliteStore(path, Date.now);
const snapshot = await store.readSnapshot(vaultId, 0, { maxOperations: 1, maxPayloadBytes: 0 });
if (!snapshot) throw new Error("No vault");
for (let head = snapshot.head; ; ) {
	const random = (size: number): Uint8Array => new Uint8Array(randomBytes(size));
	const next = { seq: head.seq + 1, hash: random(32) };
	const operation = { ...next, header: random(131), signature: random(64), payload: random(16) };
	await store.append(vaultId, head, [operation], { added: [], revoked: [] });
	head = next;
}
