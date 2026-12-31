import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { describe, test } from "node:test";
import {
	advance,
	type Device,
	deviceAddPayload,
	epochChangePayload,
	genesisPayload,
	type HeaderFields,
	keyPackage,
	type Log,
	list,
	newDevice,
	newLog,
	type Operation,
	operation,
} from "../conformance/client.ts";
import { checked, isVaultId } from "../src/core/bytes.ts";
import { decodeOperation } from "../src/core/codec.ts";
import { applyOperation, emptyLog, type LogState } from "../src/core/log.ts";

const copy = (bytes: Uint8Array) => new Uint8Array(bytes);

const apply = async (state: LogState, { header, signature, payload }: Operation) =>
	applyOperation(state, await decodeOperation(copy(header), copy(signature), copy(payload)));

const [author, member, revoked, stranger] = [newDevice(), newDevice(), newDevice(), newDevice()];
const empty = newLog();
const start = emptyLog(checked(copy(empty.vaultId), isVaultId));

// The author adds two devices and revokes one, so the log is at epoch 2 with two members.
let log: Log = empty;
let state = start;
for (const [kind, payload] of [
	[1, genesisPayload(author.publicKey)],
	[3, deviceAddPayload(member.publicKey, 1)],
	[3, deviceAddPayload(revoked.publicKey, 1)],
	[4, epochChangePayload([revoked], [author, member])],
] as const) {
	const next = operation(log, author, kind, payload);
	const applied = await apply(state, next);
	assert.ok(applied !== "invalid");
	log = advance(log, next);
	state = applied;
}

const next = (kind: number, payload: Buffer, changes: Partial<HeaderFields> = {}, by = author): Operation =>
	operation(log, by, kind, payload, changes);
const data = (changes: Partial<HeaderFields> = {}, by?: Device) => next(2, Buffer.from("data"), changes, by);
const add = (payload: Buffer) => next(3, payload);
const change = (gone: Device[], remaining: Device[]) => next(4, epochChangePayload(gone, remaining));

const packages = (...devices: Device[]): Buffer[] => devices.map(({ id }) => keyPackage(id));
const inOrder = [author, member].sort((a, b) => Buffer.compare(a.id, b.id));
const reversed = inOrder.toReversed();
const smallOrderKey = Buffer.from(`ec${"ff".repeat(30)}7f`, "hex");

const valid: Record<string, Operation> = {
	"data by the author": data(),
	"data by another member": data({}, member),
	"empty data": next(2, Buffer.alloc(0)),
	"device_add with a package for each epoch": add(deviceAddPayload(stranger.publicKey, 2)),
	"epoch_change that revokes a member": change([member], [author]),
	"epoch_change that revokes nobody": change([], [author, member]),
};

const invalid: Record<string, Operation> = {
	"1: protocol_version": data({ version: 2 }),
	"1: vault_id": data({ vaultId: randomBytes(16) }),
	"1: seq": data({ seq: log.head.seq + 2 }),
	"1: prev_hash": data({ prevHash: randomBytes(32) }),
	"1: kind 0": next(0, Buffer.alloc(0)),
	"1: kind 5": next(5, Buffer.alloc(0)),
	"1: epoch of data": data({ epoch: 1 }),
	"1: epoch of device_add": next(3, deviceAddPayload(stranger.publicKey, 2), { epoch: 3 }),
	"1: epoch of epoch_change": next(4, epochChangePayload([], [author, member]), { epoch: 2 }),
	"2: payload_length": data({ payloadLength: 5 }),
	"2: payload_hash": data({ payloadHash: randomBytes(32) }),
	"3: author is not a member": data({}, stranger),
	"3: author was revoked": data({}, revoked),
	"4: signature by another key": data({ deviceId: author.id }, member),
	"5: genesis after seq 1": next(1, genesisPayload(stranger.publicKey), {}, stranger),
	"5: device_add of a member": add(deviceAddPayload(member.publicKey, 2)),
	"5: device_add of a revoked device": add(deviceAddPayload(revoked.publicKey, 2)),
	"5: device_add of a bad key": add(deviceAddPayload(smallOrderKey, 2)),
	"5: device_add with too few packages": add(deviceAddPayload(stranger.publicKey, 1)),
	"5: device_add with too many packages": add(deviceAddPayload(stranger.publicKey, 3)),
	"5: device_add with a package for another device": add(
		Buffer.concat([stranger.publicKey, randomBytes(32), list(packages(stranger, author))]),
	),
	"5: device_add with a trailing byte": add(
		Buffer.concat([deviceAddPayload(stranger.publicKey, 2), Buffer.alloc(1)]),
	),
	"5: device_add with a count that does not fit": add(
		Buffer.concat([stranger.publicKey, randomBytes(32), Buffer.alloc(4, 0xff)]),
	),
	"5: epoch_change revokes a stranger": change([stranger], [author, member]),
	"5: epoch_change revokes a revoked device": change([revoked], [author, member]),
	"5: epoch_change revokes its author": change([author], [member]),
	"5: epoch_change without a package for a member": change([], [author]),
	"5: epoch_change with a package for a revoked device": change([member], [author, member]),
	"5: epoch_change with two packages for a member": change([], [author, author]),
	"5: epoch_change with unsorted packages": next(4, Buffer.concat([list([]), list(packages(...reversed))])),
	"5: epoch_change revokes a member twice": next(
		4,
		Buffer.concat([list([member.id, member.id]), list(packages(author))]),
	),
	"5: epoch_change with a trailing byte": next(
		4,
		Buffer.concat([epochChangePayload([], [author, member]), Buffer.alloc(1)]),
	),
};

const first = (kind: number, payload: Buffer, by = author) => operation(empty, by, kind, payload);
const invalidFirst: Record<string, Operation> = {
	"5: seq 1 is not genesis": operation(empty, author, 2, Buffer.alloc(0), { epoch: 0 }),
	"3: genesis by a device that is not in it": first(1, genesisPayload(author.publicKey), stranger),
	"5: genesis with a package for another device": first(
		1,
		Buffer.concat([author.publicKey, randomBytes(32), ...packages(stranger)]),
	),
	"5: genesis with a trailing byte": first(
		1,
		Buffer.concat([genesisPayload(author.publicKey), Buffer.alloc(1)]),
	),
};

describe("log validity", () => {
	for (const [name, candidate] of Object.entries(valid)) {
		test(`accepts ${name}`, async () => assert.notEqual(await apply(state, candidate), "invalid"));
	}
	for (const [name, candidate] of Object.entries(invalid)) {
		test(`rejects ${name}`, async () => assert.equal(await apply(state, candidate), "invalid"));
	}
	for (const [name, candidate] of Object.entries(invalidFirst)) {
		test(`rejects ${name}`, async () => assert.equal(await apply(start, candidate), "invalid"));
	}
});
