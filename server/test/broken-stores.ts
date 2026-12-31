// Broken on purpose. A test that accepts one of them proves nothing.
import type { Head, MembershipChange, StoredOperation } from "../src/core/storage.ts";
import { SqliteStore } from "../src/node/sqlite.ts";

/** The swap ignores the hash of the expected head. */
export class SeqOnlyStore extends SqliteStore {
	override async append(
		vaultId: Uint8Array,
		expected: Head,
		operations: StoredOperation[],
		change: MembershipChange,
	): Promise<"committed" | "head_mismatch"> {
		const row = this.db.prepare("SELECT head_hash FROM vaults WHERE vault_id = ?").get(vaultId);
		const hash = row?.["head_hash"];
		if (!(hash instanceof Uint8Array)) throw new Error("No vault");
		return super.append(vaultId, { seq: expected.seq, hash }, operations, change);
	}
}

/** No compare-and-swap: the last writer replaces what others committed after its expected head. */
export class LastWriterWinsStore extends SqliteStore {
	override async append(
		vaultId: Uint8Array,
		expected: Head,
		operations: StoredOperation[],
		change: MembershipChange,
	): Promise<"committed" | "head_mismatch"> {
		this.db.exec("DROP TRIGGER IF EXISTS operations_no_delete");
		this.db.prepare("DELETE FROM operations WHERE vault_id = ? AND seq > ?").run(vaultId, expected.seq);
		this.db
			.prepare("UPDATE vaults SET head_seq = ?, head_hash = ? WHERE vault_id = ?")
			.run(expected.seq, expected.hash, vaultId);
		return super.append(vaultId, expected, operations, change);
	}
}

/** Reads the value and deletes it in two steps, so two callers can both get it. */
export class TwoStepTakeStore extends SqliteStore {
	override async take(key: Uint8Array): Promise<Uint8Array | null> {
		const value = await this.get(key);
		await super.take(key);
		return value;
	}
}
