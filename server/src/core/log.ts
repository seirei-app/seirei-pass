import {
	type Bytes,
	checked,
	compareBytes,
	DecodeError,
	type DeviceId,
	equalBytes,
	type Hash,
	isHash,
	sha256,
	toHex,
	type VaultId,
} from "./bytes.ts";
import {
	computeDeviceId,
	decodePayload,
	enc,
	type Operation,
	type Payload,
	PROTOCOL_VERSION,
} from "./codec.ts";
import { type CheckedPublicKey, isValidPublicKey, verifySignature } from "./ed25519.ts";
import type { MembershipChange } from "./storage.ts";

export type LogMember = { deviceId: DeviceId; signingPublicKey: CheckedPublicKey; revoked: boolean };

/** Every device that the log ever added, by the hex form of its ID. */
export type Members = ReadonlyMap<string, LogMember>;

export type LogState = {
	vaultId: VaultId;
	head: { seq: number; hash: Hash };
	epoch: number;
	members: Members;
};

export const emptyLog = (vaultId: VaultId): LogState => ({
	vaultId,
	head: { seq: 0, hash: checked(new Uint8Array(32), isHash) },
	epoch: 0,
	members: new Map(),
});

export const findMember = (members: Members, deviceId: DeviceId): LogMember | undefined =>
	members.get(toHex(deviceId));

export function membershipChange(before: Members, after: Members): MembershipChange {
	const change: MembershipChange = { added: [], revoked: [] };
	for (const [id, member] of after) {
		const previous = before.get(id);
		if (!previous) change.added.push(member);
		else if (member.revoked && !previous.revoked) change.revoked.push(member.deviceId);
	}
	return change;
}

/** Implements "Log validity" for one operation. */
export async function applyOperation(state: LogState, operation: Operation): Promise<LogState | "invalid"> {
	const { header } = operation;
	if (
		header.protocolVersion !== PROTOCOL_VERSION ||
		!equalBytes(header.vaultId, state.vaultId) ||
		header.seq !== state.head.seq + 1 ||
		!equalBytes(header.prevHash, state.head.hash) ||
		header.payloadLength !== operation.payload.length ||
		!equalBytes(header.payloadHash, await sha256(operation.payload))
	) {
		return "invalid";
	}
	const payload = tryDecodePayload(header.kind, operation.payload);
	if (payload === "invalid") return "invalid";
	const isGenesis = payload.kind === "genesis";
	const startsEpoch = isGenesis || payload.kind === "epoch_change";
	if (isGenesis !== (header.seq === 1)) return "invalid";
	if (header.epoch !== state.epoch + (startsEpoch ? 1 : 0)) return "invalid";

	const author = isGenesis
		? await newMember(payload.signingPublicKey)
		: findMember(state.members, header.deviceId);
	if (!author || author.revoked || !equalBytes(author.deviceId, header.deviceId)) return "invalid";
	const message = enc("operation", operation.headerBytes);
	if (!(await verifySignature(author.signingPublicKey, message, operation.signature))) return "invalid";

	const members = await nextMembers(state, author, payload);
	if (members === "invalid") return "invalid";
	return {
		vaultId: state.vaultId,
		head: { seq: header.seq, hash: operation.hash },
		epoch: header.epoch,
		members,
	};
}

function tryDecodePayload(kind: number, bytes: Bytes): Payload | "invalid" {
	try {
		return decodePayload(kind, bytes);
	} catch (error) {
		if (error instanceof DecodeError) return "invalid";
		throw error;
	}
}

async function newMember(signingPublicKey: Bytes): Promise<LogMember | null> {
	if (!isValidPublicKey(signingPublicKey)) return null;
	return { deviceId: await computeDeviceId(signingPublicKey), signingPublicKey, revoked: false };
}

async function nextMembers(
	state: LogState,
	author: LogMember,
	payload: Payload,
): Promise<Members | "invalid"> {
	switch (payload.kind) {
		case "genesis":
			if (!equalBytes(payload.recipient, author.deviceId)) return "invalid";
			return withMembers(state.members, author);
		case "data":
			return state.members;
		case "device_add": {
			const added = await newMember(payload.signingPublicKey);
			if (
				!added ||
				findMember(state.members, added.deviceId) ||
				payload.recipients.length !== state.epoch ||
				!payload.recipients.every((recipient) => equalBytes(recipient, added.deviceId))
			) {
				return "invalid";
			}
			return withMembers(state.members, added);
		}
		case "epoch_change": {
			const revoked: LogMember[] = [];
			for (const deviceId of payload.revoked) {
				const member = findMember(state.members, deviceId);
				if (!member || member.revoked || member === author) return "invalid";
				revoked.push({ ...member, revoked: true });
			}
			const members = withMembers(state.members, ...revoked);
			const remaining = [...members.values()].filter((member) => !member.revoked);
			if (
				!isStrictlyAscending(payload.revoked) ||
				!isStrictlyAscending(payload.recipients) ||
				payload.recipients.length !== remaining.length ||
				!payload.recipients.every((recipient) => findMember(members, recipient)?.revoked === false)
			) {
				return "invalid";
			}
			return members;
		}
		default: {
			const _exhaustive: never = payload;
			return _exhaustive;
		}
	}
}

const withMembers = (members: Members, ...changed: LogMember[]): Members =>
	new Map([...members, ...changed.map((member): [string, LogMember] => [toHex(member.deviceId), member])]);

const isStrictlyAscending = (ids: DeviceId[]): boolean =>
	ids.every((id, index) => {
		const previous = ids[index - 1];
		return previous === undefined || compareBytes(previous, id) < 0;
	});
