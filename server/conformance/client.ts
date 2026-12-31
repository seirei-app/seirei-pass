// A second implementation of the encoding, written from the specification. It must not import from
// src/, so that a mistake in the server's encoding cannot cancel itself out.
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { readFileSync } from "node:fs";

export type Fetch = (url: string, init: RequestInit) => Promise<Response>;
export type Target = { fetch: Fetch; baseUrl: string; origin: string; admissionToken: string };

const sha256 = (bytes: Uint8Array): Buffer => createHash("sha256").update(bytes).digest();

function uint(size: 1 | 2 | 4 | 8, value: number): Buffer {
	const bytes = Buffer.alloc(8);
	bytes.writeBigUInt64BE(BigInt(value));
	return bytes.subarray(8 - size);
}

export const labelled = (label: string, ...fields: Uint8Array[]): Buffer =>
	Buffer.concat([Buffer.from(`seirei-pass/sync/v1/${label}`), uint(1, 0), ...fields]);

export const list = (elements: Uint8Array[]): Buffer =>
	Buffer.concat([uint(4, elements.length), ...elements]);

export type Device = { id: Buffer; publicKey: Buffer; sign: (message: Buffer) => Buffer };

export const deviceIdOf = (publicKey: Uint8Array): Buffer => sha256(labelled("device-id", publicKey));

export function newDevice(): Device {
	const { publicKey, privateKey } = generateKeyPairSync("ed25519");
	const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
	return { id: deviceIdOf(raw), publicKey: raw, sign: (message) => sign(null, message, privateKey) };
}

const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const sha512 = (bytes: Uint8Array): Buffer => createHash("sha512").update(bytes).digest();
const littleEndian = (bytes: Uint8Array): bigint =>
	BigInt(`0x${Buffer.from(bytes).reverse().toString("hex")}`);

/** RFC 8032, section 5.1.5 */
function secretScalar(seed: Uint8Array): bigint {
	const lower = littleEndian(sha512(seed).subarray(0, 32));
	return (lower & (2n ** 254n - 8n)) | (2n ** 254n);
}

/**
 * A device with the key `[a]B + T` of vector ed-09-1, where `T` has order 8. Its signatures satisfy
 * S6, because it tries nonces until `k` is a multiple of 8. Only K4 rejects it.
 */
export function mixedOrderDevice(): Device {
	const file = new URL("../../docs/specs/test-vectors/ed25519-verify.json", import.meta.url);
	const { cases } = JSON.parse(readFileSync(file, "utf8"));
	const vector = cases.find(({ id }: { id: string }) => id === "ed-09-1");
	const publicKey = Buffer.from(vector.input.public_key, "hex");
	const a = secretScalar(sha256(Buffer.from("seirei-pass test vector\0ed-09-1\0seed")));
	const signWithMultipleOf8 = (message: Buffer): Buffer => {
		for (;;) {
			const nonce = generateKeyPairSync("ed25519");
			const R = nonce.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
			const seed = nonce.privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32);
			const k = littleEndian(sha512(Buffer.concat([R, publicKey, message]))) % L;
			if (k % 8n !== 0n) continue;
			const S = (secretScalar(seed) + k * a) % L;
			return Buffer.concat([R, Buffer.from(S.toString(16).padStart(64, "0"), "hex").reverse()]);
		}
	};
	return { id: deviceIdOf(publicKey), publicKey, sign: signWithMultipleOf8 };
}

export type Head = { seq: number; hash: Buffer };
export type Operation = { header: Buffer; signature: Buffer; payload: Buffer };
export type Log = { vaultId: Buffer; head: Head; epoch: number };

export type HeaderFields = {
	version: number;
	vaultId: Uint8Array;
	seq: number;
	prevHash: Uint8Array;
	kind: number;
	epoch: number;
	deviceId: Uint8Array;
	payloadLength: number;
	payloadHash: Uint8Array;
};

export const encodeHeader = (fields: HeaderFields): Buffer =>
	Buffer.concat([
		uint(2, fields.version),
		fields.vaultId,
		uint(8, fields.seq),
		fields.prevHash,
		uint(1, fields.kind),
		uint(4, fields.epoch),
		fields.deviceId,
		uint(4, fields.payloadLength),
		fields.payloadHash,
	]);

export type HeadStatementFields = {
	version: number;
	vaultId: Uint8Array;
	deviceId: Uint8Array;
	seq: number;
	headHash: Uint8Array;
	issuedAt: number;
};

export const encodeHeadStatement = (fields: HeadStatementFields): Buffer =>
	Buffer.concat([
		uint(2, fields.version),
		fields.vaultId,
		fields.deviceId,
		uint(8, fields.seq),
		fields.headHash,
		uint(8, fields.issuedAt),
	]);

/** Signs the next operation of a log. `changes` replaces header fields before the signature. */
export function operation(
	log: Log,
	author: Device,
	kind: number,
	payload: Buffer,
	changes: Partial<HeaderFields> = {},
): Operation {
	const header = encodeHeader({
		version: 1,
		vaultId: log.vaultId,
		seq: log.head.seq + 1,
		prevHash: log.head.hash,
		kind,
		epoch: kind === 1 || kind === 4 ? log.epoch + 1 : log.epoch,
		deviceId: author.id,
		payloadLength: payload.length,
		payloadHash: sha256(payload),
		...changes,
	});
	return { header, signature: author.sign(labelled("operation", header)), payload };
}

export const headOf = ({ header, signature }: Operation): Head => ({
	seq: Number(header.readBigUInt64BE(18)),
	hash: sha256(labelled("operation-hash", header, signature)),
});

export function advance(log: Log, ...operations: Operation[]): Log {
	const last = operations.at(-1);
	return last ? { ...log, head: headOf(last), epoch: last.header.readUInt32BE(59) } : log;
}

export const newLog = (): Log => ({
	vaultId: randomBytes(16),
	head: { seq: 0, hash: Buffer.alloc(32) },
	epoch: 0,
});

// The server cannot open a key package, so random bytes stand in for the wrapped key.
export const keyPackage = (recipient: Uint8Array): Buffer => Buffer.concat([recipient, randomBytes(112)]);

export const genesisPayload = (publicKey: Uint8Array): Buffer =>
	Buffer.concat([publicKey, randomBytes(32), keyPackage(deviceIdOf(publicKey))]);

export const deviceAddPayload = (publicKey: Uint8Array, epochs: number): Buffer =>
	Buffer.concat([
		publicKey,
		randomBytes(32),
		list(Array.from({ length: epochs }, () => keyPackage(deviceIdOf(publicKey)))),
	]);

const ascending = (devices: Device[]): Buffer[] => devices.map(({ id }) => id).sort(Buffer.compare);

export const epochChangePayload = (revoked: Device[], remaining: Device[]): Buffer =>
	Buffer.concat([list(ascending(revoked)), list(ascending(remaining).map(keyPackage))]);

export const base64url = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");

export const toWire = ({ header, signature, payload }: Operation) => ({
	header: base64url(header),
	signature: base64url(signature),
	payload: base64url(payload),
});

export const headToWire = ({ seq, hash }: Head) => ({ seq, hash: base64url(hash) });

export type Reply = { status: number; headers: Headers; text: string; body: Record<string, unknown> };

export class Client {
	readonly target: Target;

	constructor(target: Target) {
		this.target = target;
	}

	async send(
		method: string,
		path: string,
		options: {
			token?: string;
			json?: unknown;
			body?: string | Uint8Array<ArrayBuffer> | ReadableStream;
			headers?: Record<string, string>;
		} = {},
	): Promise<Reply> {
		const body = options.json === undefined ? options.body : JSON.stringify(options.json);
		const headers = new Headers(options.headers);
		if (body !== undefined && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
		if (options.token !== undefined) headers.set("Authorization", `Bearer ${options.token}`);
		const response = await this.target.fetch(this.target.baseUrl + path, {
			method,
			headers,
			...(body !== undefined && { body, duplex: "half" }),
		});
		const text = await response.text();
		return {
			status: response.status,
			headers: response.headers,
			text,
			body: text === "" ? {} : JSON.parse(text),
		};
	}

	challenge = (deviceId: Uint8Array): Promise<Reply> =>
		this.send("POST", "/v1/auth/challenges", { json: { device_id: base64url(deviceId) } });

	/** Answers a challenge. `origin` is the value that the device signs. */
	answer(device: Device, challenge: string, origin = this.target.origin): Promise<Reply> {
		const originBytes = Buffer.from(origin);
		const message = labelled(
			"session",
			uint(2, 1),
			uint(4, originBytes.length),
			originBytes,
			device.id,
			Buffer.from(challenge, "base64url"),
		);
		return this.send("POST", "/v1/auth/sessions", {
			json: {
				signing_public_key: base64url(device.publicKey),
				challenge,
				signature: base64url(device.sign(message)),
			},
		});
	}

	async session(device: Device): Promise<string> {
		const { body } = await this.challenge(device.id);
		const reply = await this.answer(device, String(body["challenge"]));
		if (reply.status !== 201) throw new Error(`No session: ${reply.status} ${reply.text}`);
		return String(reply.body["session_token"]);
	}

	create = (genesis: Operation, token = this.target.admissionToken): Promise<Reply> =>
		this.send("POST", "/v1/vaults", { token, json: { operation: toWire(genesis) } });

	append = (token: string, log: Log, operations: Operation[]): Promise<Reply> =>
		this.send("POST", operationsPath(log.vaultId), { token, json: appendBody(log.head, operations) });

	fetchPage = (token: string, vaultId: Uint8Array, query = "after=0"): Promise<Reply> =>
		this.send("GET", `${operationsPath(vaultId)}?${query}`, { token });

	publish(
		token: string,
		vaultId: Uint8Array,
		device: Device,
		head: Head,
		changes: { version?: number; vaultId?: Uint8Array; deviceId?: Uint8Array; path?: Uint8Array } = {},
	): Promise<Reply> {
		const statement = encodeHeadStatement({
			version: changes.version ?? 1,
			vaultId: changes.vaultId ?? vaultId,
			deviceId: changes.deviceId ?? device.id,
			seq: head.seq,
			headHash: head.hash,
			issuedAt: Math.floor(Date.now() / 3_600_000) * 3_600_000,
		});
		const signature = device.sign(labelled("head-statement", statement));
		const path = `/v1/vaults/${base64url(vaultId)}/heads/${base64url(changes.path ?? device.id)}`;
		return this.send("PUT", path, {
			token,
			json: { statement: base64url(statement), signature: base64url(signature) },
		});
	}

	/** Creates a vault with one new member that has a session. */
	async newVault(): Promise<{ device: Device; token: string; log: Log; genesis: Operation }> {
		const device = newDevice();
		const empty = newLog();
		const genesis = operation(empty, device, 1, genesisPayload(device.publicKey));
		const reply = await this.create(genesis);
		if (reply.status !== 201) throw new Error(`No vault: ${reply.status} ${reply.text}`);
		return { device, token: await this.session(device), log: advance(empty, genesis), genesis };
	}
}

export const operationsPath = (vaultId: Uint8Array): string => `/v1/vaults/${base64url(vaultId)}/operations`;

export const appendBody = (expected: Head, operations: Operation[]) => ({
	expected_head: headToWire(expected),
	operations: operations.map(toWire),
});

export function dataBatch(log: Log, author: Device, ...sizes: number[]): Operation[] {
	const batch: Operation[] = [];
	for (const size of sizes) {
		batch.push(operation(advance(log, ...batch), author, 2, randomBytes(size)));
	}
	return batch;
}
