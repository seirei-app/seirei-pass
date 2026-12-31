export type Head = { seq: number; hash: Uint8Array };

export type StoredOperation = {
	seq: number;
	hash: Uint8Array;
	header: Uint8Array;
	signature: Uint8Array;
	payload: Uint8Array;
};

export type Member = { deviceId: Uint8Array; signingPublicKey: Uint8Array; revoked: boolean };

/** `added` holds new members. `revoked` holds the IDs of members that lose access. */
export type MembershipChange = { added: Member[]; revoked: Uint8Array[] };

export type PageLimits = { maxOperations: number; maxPayloadBytes: number };

export type Snapshot = {
	head: Head;
	/** Every device that the log ever added, including revoked ones. */
	members: Member[];
	/**
	 * The operations after `afterSeq`, in order and without a gap, up to the page limits.
	 * The first one is present even if its payload alone is over the limit.
	 */
	operations: StoredOperation[];
	headStatements: { deviceId: Uint8Array; statement: Uint8Array }[];
};

/**
 * Stores and returns bytes. The core owns every protocol rule. The full text of these
 * requirements is in "Storage adapter contract" in docs/specs/sync-protocol.md.
 *
 * - ST-2: After a crash or a failure, storage holds a complete batch or none of it.
 * - ST-4: A read that starts after a commit returns that commit or a later one.
 * - ST-6: No method changes or deletes a stored operation. `(vault_id, seq)` is unique.
 * - ST-7: Data comes back byte for byte.
 * - ST-9: If the adapter cannot tell whether a commit happened, it throws.
 * - ST-10: No method returns or changes data of another vault.
 */
export interface VaultStore {
	createVault(
		vaultId: Uint8Array,
		genesis: StoredOperation,
		members: Member[],
	): Promise<"created" | "exists">;
	/** ST-5: Everything in the snapshot is from one point in time. */
	readSnapshot(vaultId: Uint8Array, afterSeq: number, limits: PageLimits): Promise<Snapshot | null>;
	/**
	 * ST-1: Commits everything if the head equals `expected` in `seq` and `hash`, else nothing.
	 * ST-3: Returns "committed" only when the data is durable.
	 */
	append(
		vaultId: Uint8Array,
		expected: Head,
		operations: StoredOperation[],
		change: MembershipChange,
	): Promise<"committed" | "head_mismatch">;
	/** Replaces the statement of this device unless the stored one has a higher `seq`. */
	putHeadStatement(
		vaultId: Uint8Array,
		deviceId: Uint8Array,
		seq: number,
		statement: Uint8Array,
	): Promise<"stored" | "stale">;
}

/** Values that expire. `expiresAt` is in Unix seconds, and a value is gone at that second. */
export interface EphemeralStore {
	put(key: Uint8Array, value: Uint8Array, expiresAt: number): Promise<"stored" | "exists">;
	/** ST-8: Returns a value to at most one caller, and never an expired one. */
	take(key: Uint8Array): Promise<Uint8Array | null>;
	get(key: Uint8Array): Promise<Uint8Array | null>;
}
