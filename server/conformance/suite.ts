import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { connect } from "node:net";
import { setTimeout as sleep } from "node:timers/promises";
import {
	advance,
	appendBody,
	base64url,
	Client,
	dataBatch,
	deviceAddPayload,
	epochChangePayload,
	genesisPayload,
	type Head,
	headOf,
	headToWire,
	mixedOrderDevice,
	newDevice,
	newLog,
	type Operation,
	operation,
	operationsPath,
	type Reply,
	toWire,
} from "./client.ts";
import { type ServerProcess, startServer, temporaryDirectory } from "./server-process.ts";

/** `shortLived` expires challenges and sessions within seconds. */
export type Context = { server: ServerProcess; shortLived: ServerProcess };
type Checks = Record<string, (context: Context) => Promise<void>>;

function expectReply(reply: Reply, status: number, code?: string): void {
	assert.deepEqual([reply.status, reply.body["code"]], [status, code], reply.text);
	assert.equal(reply.headers.get("Cache-Control"), "no-store");
	if (code !== undefined) {
		assert.equal(reply.headers.get("Content-Type"), "application/problem+json");
		assert.equal(reply.body["status"], status);
		assert.equal(typeof reply.body["type"], "string");
		assert.equal(typeof reply.body["title"], "string");
	}
}

function expectHeadMismatch(reply: Reply, head: Head): void {
	expectReply(reply, 409, "head_mismatch");
	assert.deepEqual(reply.body["head"], headToWire(head));
}

async function expectLog(client: Client, token: string, operations: Operation[]): Promise<void> {
	const vaultId = operations[0]?.header.subarray(2, 18) ?? Buffer.alloc(0);
	const reply = await client.fetchPage(token, vaultId);
	expectReply(reply, 200);
	assert.deepEqual(reply.body["operations"], operations.map(toWire));
	const last = operations.at(-1);
	assert.deepEqual(reply.body["head"], last && headToWire(headOf(last)));
	assert.equal(reply.body["has_more"], false);
}

/** A vault with two members that both have a session. */
async function twoMembers(client: Client) {
	const { device: first, token: firstToken, log: start, genesis } = await client.newVault();
	const second = newDevice();
	const added = operation(start, first, 3, deviceAddPayload(second.publicKey, 1));
	expectReply(await client.append(firstToken, start, [added]), 201);
	const log = advance(start, added);
	return { first, firstToken, second, secondToken: await client.session(second), log, genesis, added };
}

const vectors: Checks = {
	"device_add accepts exactly the keys that pass the key check": async ({ server }) => {
		const client = new Client(server.target);
		const file = new URL("../../docs/specs/test-vectors/ed25519-verify.json", import.meta.url);
		const { cases } = JSON.parse(readFileSync(file, "utf8"));
		const keys = new Map<string, { id: string; valid: boolean }>();
		for (const { id, input, output } of cases) keys.set(input.public_key, { id, valid: output.key_valid });
		assert.ok([...keys.values()].some(({ valid }) => valid));
		for (const [hex, { id, valid }] of keys) {
			const { device, token, log } = await client.newVault();
			const payload = deviceAddPayload(Buffer.from(hex, "hex"), 1);
			const reply = await client.append(token, log, [operation(log, device, 3, payload)]);
			assert.equal(reply.status, valid ? 201 : 422, id);
		}
	},

	"a mixed-order key whose signatures satisfy S6 gets no session and no vault": async ({ server }) => {
		const client = new Client(server.target);
		const device = mixedOrderDevice();
		const { body } = await client.challenge(device.id);
		const session = await client.answer(device, String(body["challenge"]));
		expectReply(session, 401, "authentication_failed");
		const genesis = operation(newLog(), device, 1, genesisPayload(device.publicKey));
		expectReply(await client.create(genesis), 422, "invalid_operation");
	},
};

const shapes: Checks = {
	"every endpoint answers with its status and fields": async ({ server }) => {
		const client = new Client(server.target);
		const wellKnown = await client.send("GET", "/.well-known/seirei-sync");
		expectReply(wellKnown, 200);
		assert.deepEqual(wellKnown.body, {
			protocol_versions: [1],
			limits: {
				max_payload_bytes: 262144,
				max_operations_per_append: 16,
				max_append_payload_bytes: 524288,
				max_page_payload_bytes: 1048576,
			},
		});
		const device = newDevice();
		const challenge = await client.challenge(device.id);
		expectReply(challenge, 201);
		const session = await client.answer(device, String(challenge.body["challenge"]));
		expectReply(session, 201);
		for (const [reply, name, ttl] of [
			[challenge, "challenge", 60],
			[session, "session_token", 900],
		] as const) {
			assert.deepEqual(Object.keys(reply.body), [name, "expires_at"]);
			assert.equal(Buffer.from(String(reply.body[name]), "base64url").length, 32);
			assert.ok(Number(reply.body["expires_at"]) <= Date.now() / 1000 + ttl);
		}
		const token = String(session.body["session_token"]);

		const genesis = operation(newLog(), device, 1, genesisPayload(device.publicKey));
		const log = advance({ ...newLog(), vaultId: genesis.header.subarray(2, 18) }, genesis);
		const created = await client.create(genesis);
		expectReply(created, 201);
		assert.deepEqual(created.body, { head: headToWire(log.head) });
		const [data, ...none] = dataBatch(log, device, 1024);
		assert.ok(data && none.length === 0);
		const appended = await client.append(token, log, [data]);
		expectReply(appended, 201);
		assert.deepEqual(appended.body, { head: headToWire(headOf(data)) });
		await expectLog(client, token, [genesis, data]);
		const ahead = await client.fetchPage(token, log.vaultId, "after=99");
		expectReply(ahead, 200);
		assert.deepEqual(ahead.body["operations"], []);
		assert.deepEqual(ahead.body["head"], headToWire(headOf(data)));
		expectReply(await client.send("DELETE", "/v1/auth/sessions/current", { token }), 204);
	},

	"unknown routes, methods, and versions": async ({ server }) => {
		const client = new Client(server.target);
		expectReply(await client.send("GET", "/v1/unknown"), 400, "malformed_request");
		expectReply(await client.send("GET", "/v1/vaults"), 400, "malformed_request");
		expectReply(await client.send("GET", "/v2/vaults"), 404, "unsupported_version");
		expectReply(await client.send("POST", "/v10/vaults"), 404, "unsupported_version");
	},

	"requests that fetch cannot send": async ({ server }) => {
		const { hostname, port } = new URL(server.target.baseUrl);
		const known = "GET /.well-known/seirei-sync HTTP/1.1\r\n";
		const post = "POST /v1/auth/challenges HTTP/1.1\r\nContent-Type: application/json\r\n";
		for (const [request, status, code] of [
			["TRACE / HTTP/1.1\r\n\r\n", 400, "malformed_request"],
			["OPTIONS * HTTP/1.1\r\n\r\n", 400, "malformed_request"],
			["GET http://other.example.test/v1/vaults HTTP/1.1\r\n\r\n", 400, "malformed_request"],
			["GET //[/v1/vaults HTTP/1.1\r\n\r\n", 400, "malformed_request"],
			["not HTTP\r\n\r\n", 400, "malformed_request"],
			[`${post}Transfer-Encoding: chunked\r\n\r\nzz\r\n`, 400, "malformed_request"],
			[`${known}X-Long: ${"x".repeat(64 * 1024)}\r\n\r\n`, 413, "too_large"],
			[`${known}Expect: other\r\n\r\n`, 200],
			[`${known}\r\n`, 200],
		] as const) {
			const socket = connect(Number(port), hostname);
			socket.write(request.replace("\r\n", "\r\nConnection: close\r\n"));
			const text = (await socket.setEncoding("utf8").toArray()).join("");
			const [head = "", body = ""] = text.split("\r\n\r\n");
			assert.ok(head.startsWith(`HTTP/1.1 ${status} `), `${request.slice(0, 60)}: ${head}`);
			assert.match(head, /^cache-control: no-store$/im);
			assert.equal(JSON.parse(body).code, code);
		}
	},

	"bodies that are not the exact JSON shape": async ({ server }) => {
		const client = new Client(server.target);
		const id = base64url(newDevice().id);
		const post = (body: string | Uint8Array<ArrayBuffer>, headers?: Record<string, string>) =>
			client.send("POST", "/v1/auth/challenges", { body, ...(headers && { headers }) });
		expectReply(await post(`{"device_id":"${id}"}`), 201);
		for (const body of [
			"",
			"null",
			"[]",
			"{}",
			`{"device_id":"${id}"`,
			`{"device_id":"${id}"} x`,
			`{"device_id":"${id}","extra":1}`,
			`{"device_id":"${id}","device_id":"${id}"}`,
			`{"device_id":"${id}","device\\u005fid":"${id}"}`,
			`{"device\\u005fid":"${id}"}`,
			`{"device_id":["${id}"]}`,
			`{"device_id":null}`,
			`\ufeff{"device_id":"${id}"}`,
			new Uint8Array([...Buffer.from('{"device_id":"'), 0xff, ...Buffer.from('"}')]),
		]) {
			expectReply(await post(body), 400, "malformed_request");
		}
		expectReply(
			await post(`{"device_id":"${id}"}`, { "Content-Type": "text/plain" }),
			400,
			"malformed_request",
		);
	},

	"base64url that is not canonical": async ({ server }) => {
		const client = new Client(server.target);
		// The last character of 32 bytes holds 2 unused bits, so "A" is canonical and "B" is not.
		const zeros = "A".repeat(43);
		const post = (id: string) => client.send("POST", "/v1/auth/challenges", { json: { device_id: id } });
		expectReply(await post(zeros), 201);
		for (const id of [
			`${zeros}=`,
			`${zeros.slice(1)}B`,
			` ${zeros}`,
			`${zeros}\n`,
			`+${zeros.slice(1)}`,
			`/${zeros.slice(1)}`,
			zeros.slice(1),
			`${zeros}A`,
			"",
		]) {
			expectReply(await post(id), 400, "malformed_request");
		}
	},

	"operations that do not decode, or break a rule": async ({ server }) => {
		const client = new Client(server.target);
		const { device, token, log } = await client.newVault();
		const [good] = dataBatch(log, device, 1);
		assert.ok(good);
		const malformed: Operation[] = [
			{ ...good, header: good.header.subarray(1) },
			{ ...good, header: Buffer.concat([good.header, Buffer.alloc(1)]) },
			{ ...good, signature: good.signature.subarray(1) },
			{ ...good, signature: Buffer.concat([good.signature, Buffer.alloc(1)]) },
			operation(log, device, 2, Buffer.alloc(1), { vaultId: Buffer.alloc(16) }),
			operation(log, device, 2, Buffer.alloc(1), { seq: 2 ** 53 }),
		];
		for (const bad of malformed) {
			expectReply(await client.append(token, log, [bad]), 400, "malformed_request");
		}
		expectReply(await client.append(token, log, []), 400, "malformed_request");
		const invalid: Operation[] = [
			{ ...good, payload: Buffer.alloc(1) },
			{ ...good, signature: randomBytes(64) },
			operation(log, device, 2, Buffer.alloc(1), { version: 2 }),
			operation(log, device, 2, Buffer.alloc(1), { vaultId: randomBytes(16) }),
			operation(log, device, 2, Buffer.alloc(1), { prevHash: randomBytes(32) }),
			operation(log, device, 2, Buffer.alloc(1), { seq: 3 }),
			operation(log, device, 5, Buffer.alloc(1)),
		];
		for (const bad of invalid) {
			expectReply(await client.append(token, log, [bad]), 422, "invalid_operation");
		}
		const addTwo = operation(log, device, 3, deviceAddPayload(newDevice().publicKey, 1));
		const next = operation(advance(log, addTwo), device, 3, deviceAddPayload(newDevice().publicKey, 1));
		expectReply(await client.append(token, log, [addTwo, next]), 422, "invalid_operation");
		expectReply(await client.append(token, log, [good]), 201);
	},

	"query parameters": async ({ server }) => {
		const client = new Client(server.target);
		const { token, log } = await client.newVault();
		for (const query of [
			"",
			"after=",
			"after=01",
			"after=-1",
			"after=1.0",
			"after=1e1",
			"after=9007199254740992",
			"after=0&after=0",
			"after=0&other=1",
			"after=0&limit=0",
			"after=0&limit=257",
		]) {
			expectReply(await client.fetchPage(token, log.vaultId, query), 400, "malformed_request");
		}
		expectReply(await client.fetchPage(token, log.vaultId, "after=9007199254740991&limit=1"), 200);
	},

	"head statements": async ({ server }) => {
		const client = new Client(server.target);
		const { first, firstToken, second, secondToken, log, genesis } = await twoMembers(client);
		const { vaultId, head } = log;
		const publish = (at: Head, changes = {}) => client.publish(firstToken, vaultId, first, at, changes);
		expectReply(await publish(headOf(genesis)), 204);
		expectReply(await publish(head), 204);
		expectReply(await publish(head), 204);
		expectReply(await publish(headOf(genesis)), 409, "stale_statement");
		expectHeadMismatch(await publish({ seq: head.seq, hash: randomBytes(32) }), head);
		expectHeadMismatch(await publish({ seq: head.seq + 1, hash: head.hash }), head);
		expectReply(await publish(head, { version: 2 }), 400, "malformed_request");
		expectReply(await publish(head, { vaultId: randomBytes(16) }), 400, "malformed_request");
		expectReply(await publish(head, { path: second.id }), 401, "authentication_failed");
		expectReply(await publish(head, { deviceId: second.id }), 401, "authentication_failed");
		const forged = await client.publish(firstToken, vaultId, { ...second, id: first.id }, head);
		expectReply(forged, 401, "authentication_failed");

		const statementCount = async (): Promise<number> => {
			const { body } = await client.fetchPage(firstToken, vaultId);
			assert.ok(Array.isArray(body["head_statements"]));
			return body["head_statements"].length;
		};
		expectReply(await client.publish(secondToken, vaultId, second, head), 204);
		assert.equal(await statementCount(), 2);
		const revocation = operation(log, first, 4, epochChangePayload([second], [first]));
		expectReply(await client.append(firstToken, log, [revocation]), 201);
		assert.equal(await statementCount(), 1);
	},
};

const KIB = 1024;

/** Pads a JSON body with whitespace, which is legal, to an exact size. */
const padTo = (size: number, json: unknown): string => JSON.stringify(json).padEnd(size, " ");

const limits: Checks = {
	"payload of one operation": async ({ server }) => {
		const client = new Client(server.target);
		const { device, token, log } = await client.newVault();
		const below = dataBatch(log, device, 256 * KIB - 1);
		expectReply(await client.append(token, log, below), 201);
		const next = advance(log, ...below);
		expectReply(await client.append(token, next, dataBatch(next, device, 256 * KIB + 1)), 413, "too_large");
		expectReply(await client.append(token, next, dataBatch(next, device, 256 * KIB)), 201);
	},

	"operations and total payload in one append": async ({ server }) => {
		const client = new Client(server.target);
		const { device, token, log } = await client.newVault();
		const quarter = 256 * KIB;
		let current = log;
		for (const [sizes, status, code] of [
			[Array(15).fill(1), 201],
			[Array(16).fill(1), 201],
			[Array(17).fill(1), 413, "too_large"],
			[[quarter, quarter - 1], 201],
			[[quarter, quarter], 201],
			[[quarter, quarter, 1], 413, "too_large"],
		] as const) {
			const batch = dataBatch(current, device, ...sizes);
			expectReply(await client.append(token, current, batch), status, code);
			if (status === 201) current = advance(current, ...batch);
		}
	},

	"append body, with and without Content-Length": async ({ server }) => {
		const client = new Client(server.target);
		const { device, token, log } = await client.newVault();
		const path = operationsPath(log.vaultId);
		let current = log;
		for (const [size, status, code] of [
			[1024 * KIB - 1, 201],
			[1024 * KIB, 201],
			[1024 * KIB + 1, 413, "too_large"],
		] as const) {
			for (const streamed of [false, true]) {
				const batch = dataBatch(current, device, 16);
				const text = padTo(size, appendBody(current.head, batch));
				const body = streamed ? new Blob([text]).stream() : text;
				expectReply(await client.send("POST", path, { token, body }), status, code);
				if (status === 201) current = advance(current, ...batch);
			}
		}
	},

	"any other body": async ({ server }) => {
		const client = new Client(server.target);
		const json = { device_id: base64url(newDevice().id) };
		for (const [size, status, code] of [
			[64 * KIB - 1, 201],
			[64 * KIB, 201],
			[64 * KIB + 1, 413, "too_large"],
		] as const) {
			const reply = await client.send("POST", "/v1/auth/challenges", { body: padTo(size, json) });
			expectReply(reply, status, code);
			const device = newDevice();
			const genesis = operation(newLog(), device, 1, genesisPayload(device.publicKey));
			const body = padTo(size, { operation: toWire(genesis) });
			const token = server.target.admissionToken;
			expectReply(await client.send("POST", "/v1/vaults", { token, body }), status, code);
		}
	},

	"total payload in one page": async ({ server }) => {
		const client = new Client(server.target);
		const { device, token, log } = await client.newVault();
		const quarter = 256 * KIB;
		const first = dataBatch(log, device, quarter, quarter);
		const second = dataBatch(advance(log, ...first), device, quarter, quarter - 1);
		const third = dataBatch(advance(log, ...second), device, 1, 1);
		expectReply(await client.append(token, log, first), 201);
		expectReply(await client.append(token, advance(log, ...first), second), 201);
		expectReply(await client.append(token, advance(log, ...second), third), 201);
		const page = async (after: number): Promise<[number, unknown]> => {
			const { body } = await client.fetchPage(token, log.vaultId, `after=${after}`);
			assert.ok(Array.isArray(body["operations"]));
			return [body["operations"].length, body["has_more"]];
		};
		// From seq 2, five payloads are exactly 1 MiB, and the sixth would be one byte over.
		assert.deepEqual(await page(1), [5, true]);
		// From seq 3, the rest of the log is far below the limit.
		assert.deepEqual(await page(2), [5, false]);
	},

	"operations in one page": async ({ server }) => {
		const client = new Client(server.target);
		const { device, token, log } = await client.newVault();
		let current = log;
		for (let round = 0; round < 16; round++) {
			const batch = dataBatch(current, device, ...Array(16).fill(1));
			expectReply(await client.append(token, current, batch), 201);
			current = advance(current, ...batch);
		}
		for (const [query, count, hasMore] of [
			["after=0", 256, true],
			["after=0&limit=256", 256, true],
			["after=0&limit=255", 255, true],
			["after=1", 256, false],
			["after=0&limit=1", 1, true],
		] as const) {
			const { body } = await client.fetchPage(token, log.vaultId, query);
			assert.ok(Array.isArray(body["operations"]));
			assert.deepEqual([body["operations"].length, body["has_more"]], [count, hasMore], query);
		}
	},
};

const compareAndSwap: Checks = {
	"50 concurrent appends with one expected head": async ({ server }) => {
		const client = new Client(server.target);
		const { device, token, log, genesis } = await client.newVault();
		const batches = Array.from({ length: 50 }, () => dataBatch(log, device, 64, 64));
		const replies = await Promise.all(batches.map((batch) => client.append(token, log, batch)));
		const winners = batches.filter((_, index) => replies[index]?.status === 201);
		assert.equal(winners.length, 1);
		const winner = winners[0] ?? [];
		for (const reply of replies) {
			if (reply.status !== 201) expectHeadMismatch(reply, advance(log, ...winner).head);
		}
		await expectLog(client, token, [genesis, ...winner]);
	},

	"a right seq with a wrong hash changes nothing": async ({ server }) => {
		const client = new Client(server.target);
		const { device, token, log, genesis } = await client.newVault();
		const wrong = { ...log, head: { ...log.head, hash: randomBytes(32) } };
		expectHeadMismatch(await client.append(token, wrong, dataBatch(wrong, device, 8)), log.head);
		await expectLog(client, token, [genesis]);
		const batch = dataBatch(log, device, 8);
		expectReply(await client.append(token, log, batch), 201);
		await expectLog(client, token, [genesis, ...batch]);
	},
};

const idempotency: Checks = {
	"the same batch again, also after the head moved": async ({ server }) => {
		const client = new Client(server.target);
		const { device, token, log, genesis } = await client.newVault();
		const batch = dataBatch(log, device, 8, 8);
		const next = advance(log, ...batch);
		const later = dataBatch(next, device, 8);
		expectReply(await client.append(token, log, batch), 201);
		const replay = await client.append(token, log, batch);
		expectReply(replay, 200);
		assert.deepEqual(replay.body, { head: headToWire(next.head) });
		expectReply(await client.append(token, next, later), 201);
		const lateReplay = await client.append(token, log, batch);
		expectReply(lateReplay, 200);
		assert.deepEqual(lateReplay.body, { head: headToWire(advance(next, ...later).head) });
		// A batch that is only partly stored is not a replay.
		const longer = [...batch, ...dataBatch(next, device, 8)];
		expectHeadMismatch(await client.append(token, log, longer), advance(next, ...later).head);
		await expectLog(client, token, [genesis, ...batch, ...later]);
	},

	"the same genesis again": async ({ server }) => {
		const client = new Client(server.target);
		const { device, token, log, genesis } = await client.newVault();
		expectReply(await client.append(token, log, dataBatch(log, device, 8)), 201);
		const replay = await client.create(genesis);
		expectReply(replay, 200);
		assert.deepEqual(replay.body, { head: headToWire(log.head) });
		const other = newDevice();
		const taken = operation({ ...newLog(), vaultId: log.vaultId }, other, 1, genesisPayload(other.publicKey));
		const reply = await client.create(taken);
		expectReply(reply, 409, "vault_exists");
		assert.equal(reply.body["head"], undefined);
	},
};

const crashes: Checks = {
	"partial: a commit is still there after SIGKILL and a restart": async () => {
		const directory = temporaryDirectory();
		try {
			const before = await startServer(directory.path);
			const client = new Client(before.target);
			const { device, token, log, genesis } = await client.newVault();
			const batch = dataBatch(log, device, 1024, 1024);
			expectReply(await client.append(token, log, batch), 201);
			await before.stop("SIGKILL");
			const after = await startServer(directory.path);
			try {
				const reconnected = new Client(after.target);
				await expectLog(reconnected, await reconnected.session(device), [genesis, ...batch]);
			} finally {
				await after.stop("SIGTERM");
			}
		} finally {
			directory.remove();
		}
	},
};

const waitUntil = (unixSeconds: unknown): Promise<void> => sleep(Number(unixSeconds) * 1000 - Date.now());

const authentication: Checks = {
	"a challenge works once, for one device, and for one origin": async ({ server }) => {
		const client = new Client(server.target);
		const [device, other] = [newDevice(), newDevice()];
		const challenge = async () => String((await client.challenge(device.id)).body["challenge"]);
		const used = await challenge();
		expectReply(await client.answer(device, used), 201);
		expectReply(await client.answer(device, used), 401, "authentication_failed");
		expectReply(await client.answer(other, await challenge()), 401, "authentication_failed");
		const passedOn = await challenge();
		const foreign = await client.answer(device, passedOn, "https://other.example.test");
		expectReply(foreign, 401, "authentication_failed");
		// The failed attempt used the challenge up.
		expectReply(await client.answer(device, passedOn), 401, "authentication_failed");
		const unknown = await client.answer(device, base64url(randomBytes(32)));
		expectReply(unknown, 401, "authentication_failed");
	},

	"an expired challenge and an expired token": async ({ shortLived }) => {
		const client = new Client(shortLived.target);
		const device = newDevice();
		const late = await client.challenge(device.id);
		await waitUntil(late.body["expires_at"]);
		const reply = await client.answer(device, String(late.body["challenge"]));
		expectReply(reply, 401, "authentication_failed");
		const { body } = await client.challenge(device.id);
		const session = await client.answer(device, String(body["challenge"]));
		expectReply(session, 201);
		const token = String(session.body["session_token"]);
		expectReply(await client.fetchPage(token, randomBytes(16)), 404, "vault_not_found");
		await waitUntil(session.body["expires_at"]);
		expectReply(await client.fetchPage(token, randomBytes(16)), 401, "session_expired");
	},

	"missing, unknown, and ended sessions": async ({ server }) => {
		const client = new Client(server.target);
		const { token, log } = await client.newVault();
		const path = `${operationsPath(log.vaultId)}?after=0`;
		const missing = await client.send("GET", path);
		expectReply(missing, 401, "session_expired");
		assert.equal(missing.headers.get("WWW-Authenticate"), "Bearer");
		expectReply(await client.fetchPage("unknown", log.vaultId), 401, "session_expired");
		expectReply(await client.fetchPage(token, log.vaultId), 200);
		expectReply(await client.send("DELETE", "/v1/auth/sessions/current", { token }), 204);
		expectReply(await client.fetchPage(token, log.vaultId), 401, "session_expired");
		expectReply(await client.send("DELETE", "/v1/auth/sessions/current", { token }), 401, "session_expired");
	},

	"the token of a revoked device": async ({ server }) => {
		const client = new Client(server.target);
		const { first, firstToken, second, secondToken, log } = await twoMembers(client);
		expectReply(await client.fetchPage(secondToken, log.vaultId), 200);
		const revocation = operation(log, first, 4, epochChangePayload([second], [first]));
		expectReply(await client.append(firstToken, log, [revocation]), 201);
		const next = advance(log, revocation);
		for (const reply of [
			await client.fetchPage(secondToken, log.vaultId),
			await client.append(secondToken, next, dataBatch(next, second, 8)),
			await client.publish(secondToken, log.vaultId, second, next.head),
		]) {
			expectReply(reply, 403, "device_revoked");
		}
		// A member cannot pass on an operation that the revoked device signed.
		const smuggled = await client.append(firstToken, next, dataBatch(next, second, 8));
		expectReply(smuggled, 422, "invalid_operation");
	},

	"a device that one batch adds and revokes": async ({ server }) => {
		const client = new Client(server.target);
		const { device, token, log } = await client.newVault();
		const brief = newDevice();
		const added = operation(log, device, 3, deviceAddPayload(brief.publicKey, 1));
		const revocation = operation(advance(log, added), device, 4, epochChangePayload([brief], [device]));
		expectReply(await client.append(token, log, [added, revocation]), 201);
		const reply = await client.fetchPage(await client.session(brief), log.vaultId);
		expectReply(reply, 403, "device_revoked");
	},

	"a wrong admission token": async ({ server }) => {
		const client = new Client(server.target);
		const device = newDevice();
		const genesis = operation(newLog(), device, 1, genesisPayload(device.publicKey));
		const wrong = base64url(randomBytes(16));
		expectReply(await client.create(genesis, wrong), 401, "authentication_failed");
		expectReply(await client.create(genesis), 201);
	},
};

const access: Checks = {
	"a member can append an operation that another member signed": async ({ server }) => {
		const client = new Client(server.target);
		const { firstToken, second, log } = await twoMembers(client);
		expectReply(await client.append(firstToken, log, dataBatch(log, second, 8)), 201);
	},

	"a stranger cannot tell an existing vault from an unknown one": async ({ server }) => {
		const client = new Client(server.target);
		const { log } = await client.newVault();
		const stranger = newDevice();
		const token = await client.session(stranger);
		const unknown = { ...log, vaultId: randomBytes(16) };
		const probes = [log, unknown].map((state) => {
			const path = operationsPath(state.vaultId);
			const batch = dataBatch(state, stranger, 8);
			return Promise.all([
				client.fetchPage(token, state.vaultId),
				client.append(token, state, batch),
				client.append(token, { ...state, head: { seq: 7, hash: state.head.hash } }, batch),
				client.publish(token, state.vaultId, stranger, state.head),
				client.send("POST", path, { token, body: "{" }),
				client.send("GET", path, { token }),
			]);
		});
		const [existing = [], missing = []] = await Promise.all(probes);
		assert.deepEqual(
			existing.map(({ status, text }) => [status, text]),
			missing.map(({ status, text }) => [status, text]),
		);
		for (const index of [0, 1, 3]) {
			const reply = existing[index];
			assert.ok(reply);
			expectReply(reply, 404, "vault_not_found");
		}
	},
};

const revocationRace: Checks = {
	"an epoch_change and an append by the revoked device": async ({ server }) => {
		const client = new Client(server.target);
		for (const order of ["revocation", "append", ...Array(10).fill("both")]) {
			const { first, firstToken, second, secondToken, log, genesis, added } = await twoMembers(client);
			const revocation = operation(log, first, 4, epochChangePayload([second], [first]));
			const batch = dataBatch(log, second, 8);
			const revoke = () => client.append(firstToken, log, [revocation]);
			const write = () => client.append(secondToken, log, batch);
			let revoked: Reply;
			let written: Reply;
			if (order === "revocation") {
				revoked = await revoke();
				written = await write();
			} else if (order === "append") {
				written = await write();
				revoked = await revoke();
			} else {
				[revoked, written] = await Promise.all([revoke(), write()]);
			}
			if (order === "revocation") assert.equal(revoked.status, 201);
			if (order === "append") assert.equal(written.status, 201);
			if (revoked.status === 201) {
				expectReply(written, 403, "device_revoked");
				await expectLog(client, firstToken, [genesis, added, revocation]);
			} else {
				expectReply(written, 201);
				expectHeadMismatch(revoked, advance(log, ...batch).head);
				await expectLog(client, firstToken, [genesis, added, ...batch]);
			}
		}
	},
};

const leaks: Checks = {
	"logs hold no token, body, ID, or planted marker": async ({ server }) => {
		const client = new Client(server.target);
		const marker = `marker-${base64url(randomBytes(12))}`;
		const { device, token, log, genesis } = await client.newVault();
		const batch = dataBatch(log, device, 32);
		expectReply(await client.append(token, log, batch), 201);
		await client.fetchPage(token, log.vaultId);
		const { body } = await client.challenge(device.id);
		const linesBefore = server.output().split("\n").length;
		const probes = [
			await client.send("POST", "/v1/auth/challenges", { json: { [marker]: marker } }),
			await client.send("POST", "/v1/auth/challenges", { body: marker }),
			await client.send("GET", `/v1/${marker}?${marker}=${marker}`),
			await client.send("GET", `/v1/vaults/${marker}/operations?after=${marker}`, { token: marker }),
			await client.send("POST", "/v1/vaults", { token: marker, json: {} }),
		];
		for (const reply of probes) assert.ok(!reply.text.includes(marker), reply.text);
		const secrets = [
			marker,
			token,
			server.target.admissionToken,
			String(body["challenge"]),
			base64url(device.id),
			base64url(device.publicKey),
			base64url(log.vaultId),
			...[genesis, ...batch].flatMap((entry) => Object.values(toWire(entry))),
		];
		// The log is a pipe, so its last lines can arrive after the replies.
		while (server.output().split("\n").length < linesBefore + probes.length) await sleep(5);
		const output = server.output();
		assert.match(output, /"route":"POST \/v1\/vaults\/\{vault_id\}\/operations","status":201/);
		for (const secret of secrets) assert.ok(!output.includes(secret), "The log holds a secret");
	},
};

/** The groups of "Server suite" in the sync protocol. */
export const suite = {
	Vectors: vectors,
	Shapes: shapes,
	Limits: limits,
	"Compare-and-swap": compareAndSwap,
	Idempotency: idempotency,
	Crashes: crashes,
	Authentication: authentication,
	Access: access,
	"Revocation race": revocationRace,
	Leaks: leaks,
} satisfies Record<string, Checks>;
