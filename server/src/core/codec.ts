import {
	type Bytes,
	checked,
	concat,
	DecodeError,
	type DeviceId,
	type Hash,
	isDeviceId,
	isHash,
	isVaultId,
	sha256,
	utf8,
	type VaultId,
} from "./bytes.ts";

export const PROTOCOL_VERSION = 1;

type Label = "operation" | "operation-hash" | "head-statement" | "session" | "device-id";

export const enc = (label: Label, ...fields: Uint8Array[]): Bytes =>
	concat(utf8(`seirei-pass/sync/v1/${label}\0`), ...fields);

export async function computeDeviceId(signingPublicKey: Bytes): Promise<DeviceId> {
	return checked(await sha256(enc("device-id", signingPublicKey)), isDeviceId);
}

export function encodeSessionMessage(origin: string, deviceId: DeviceId, challenge: Bytes): Bytes {
	const originBytes = utf8(origin);
	const integers = new DataView(new ArrayBuffer(6));
	integers.setUint16(0, PROTOCOL_VERSION);
	integers.setUint32(2, originBytes.length);
	return enc("session", new Uint8Array(integers.buffer), originBytes, deviceId, challenge);
}

class Reader {
	readonly #bytes: Bytes;
	readonly #view: DataView;
	#offset = 0;

	constructor(bytes: Bytes) {
		this.#bytes = bytes;
		this.#view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
	}

	#advance(size: number): number {
		const start = this.#offset;
		if (this.#bytes.length - start < size) throw new DecodeError();
		this.#offset += size;
		return start;
	}

	bytes = (size: number): Bytes => {
		const start = this.#advance(size);
		return this.#bytes.slice(start, start + size);
	};
	u8 = (): number => this.#view.getUint8(this.#advance(1));
	u16 = (): number => this.#view.getUint16(this.#advance(2));
	u32 = (): number => this.#view.getUint32(this.#advance(4));
	u64 = (): number => {
		const value = this.#view.getBigUint64(this.#advance(8));
		if (value > Number.MAX_SAFE_INTEGER) throw new DecodeError();
		return Number(value);
	};
	vaultId = (): VaultId => checked(this.bytes(16), isVaultId);
	deviceId = (): DeviceId => checked(this.bytes(32), isDeviceId);
	hash = (): Hash => checked(this.bytes(32), isHash);

	list<T>(elementSize: number, read: () => T): T[] {
		const count = this.u32();
		if (count * elementSize > this.#bytes.length - this.#offset) throw new DecodeError();
		return Array.from({ length: count }, read);
	}

	end(): void {
		if (this.#offset !== this.#bytes.length) throw new DecodeError();
	}
}

export type Header = {
	protocolVersion: number;
	vaultId: VaultId;
	seq: number;
	prevHash: Hash;
	kind: number;
	epoch: number;
	deviceId: DeviceId;
	payloadLength: number;
	payloadHash: Hash;
};

export function decodeHeader(bytes: Bytes): Header {
	const reader = new Reader(bytes);
	const header = {
		protocolVersion: reader.u16(),
		vaultId: reader.vaultId(),
		seq: reader.u64(),
		prevHash: reader.hash(),
		kind: reader.u8(),
		epoch: reader.u32(),
		deviceId: reader.deviceId(),
		payloadLength: reader.u32(),
		payloadHash: reader.hash(),
	};
	reader.end();
	return header;
}

export type Operation = {
	header: Header;
	headerBytes: Bytes;
	signature: Bytes;
	payload: Bytes;
	hash: Hash;
};

export async function decodeOperation(
	headerBytes: Bytes,
	signature: Bytes,
	payload: Bytes,
): Promise<Operation> {
	const header = decodeHeader(headerBytes);
	if (signature.length !== 64) throw new DecodeError();
	const hash = await sha256(enc("operation-hash", headerBytes, signature));
	return { header, headerBytes, signature, payload, hash };
}

/** `recipients` names the device of each key package. The server has no use for the wrapped keys. */
export type Payload =
	| { kind: "genesis"; signingPublicKey: Bytes; recipient: DeviceId }
	| { kind: "data" }
	| { kind: "device_add"; signingPublicKey: Bytes; recipients: DeviceId[] }
	| { kind: "epoch_change"; revoked: DeviceId[]; recipients: DeviceId[] };

const KEY_PACKAGE_SIZE = 144;
export const DEVICE_ADD_KIND = 3;

export function decodePayload(kind: number, bytes: Bytes): Payload {
	const reader = new Reader(bytes);
	const readRecipient = (): DeviceId => {
		const recipient = reader.deviceId();
		reader.bytes(KEY_PACKAGE_SIZE - recipient.length);
		return recipient;
	};
	const readSigningPublicKey = (): Bytes => {
		const signingPublicKey = reader.bytes(32);
		reader.bytes(32); // The key-agreement public key
		return signingPublicKey;
	};
	let payload: Payload;
	switch (kind) {
		case 1:
			payload = { kind: "genesis", signingPublicKey: readSigningPublicKey(), recipient: readRecipient() };
			break;
		case 2:
			return { kind: "data" };
		case DEVICE_ADD_KIND:
			payload = {
				kind: "device_add",
				signingPublicKey: readSigningPublicKey(),
				recipients: reader.list(KEY_PACKAGE_SIZE, readRecipient),
			};
			break;
		case 4:
			payload = {
				kind: "epoch_change",
				revoked: reader.list(32, reader.deviceId),
				recipients: reader.list(KEY_PACKAGE_SIZE, readRecipient),
			};
			break;
		default:
			throw new DecodeError();
	}
	reader.end();
	return payload;
}

export type HeadStatement = {
	protocolVersion: number;
	vaultId: VaultId;
	deviceId: DeviceId;
	seq: number;
	headHash: Hash;
	issuedAt: number;
};

export function decodeHeadStatement(bytes: Bytes): HeadStatement {
	const reader = new Reader(bytes);
	const statement = {
		protocolVersion: reader.u16(),
		vaultId: reader.vaultId(),
		deviceId: reader.deviceId(),
		seq: reader.u64(),
		headHash: reader.hash(),
		issuedAt: reader.u64(),
	};
	reader.end();
	return statement;
}
