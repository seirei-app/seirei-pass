import { DatabaseSync, type SQLOutputValue } from "node:sqlite";
import type {
	EphemeralStore,
	Head,
	Member,
	MembershipChange,
	PageLimits,
	Snapshot,
	StoredOperation,
	VaultStore,
} from "../core/storage.ts";

const SCHEMA_VERSION = 1;
const SCHEMA = `
	CREATE TABLE vaults (
		vault_id BLOB PRIMARY KEY,
		head_seq INTEGER NOT NULL,
		head_hash BLOB NOT NULL
	) STRICT, WITHOUT ROWID;
	CREATE TABLE operations (
		vault_id BLOB NOT NULL REFERENCES vaults,
		seq INTEGER NOT NULL,
		hash BLOB NOT NULL,
		header BLOB NOT NULL,
		signature BLOB NOT NULL,
		payload BLOB NOT NULL,
		PRIMARY KEY (vault_id, seq)
	) STRICT;
	CREATE TRIGGER operations_no_update BEFORE UPDATE ON operations
		BEGIN SELECT RAISE(ABORT, 'ST-6: stored operations are immutable'); END;
	CREATE TRIGGER operations_no_delete BEFORE DELETE ON operations
		BEGIN SELECT RAISE(ABORT, 'ST-6: stored operations are immutable'); END;
	CREATE TABLE members (
		vault_id BLOB NOT NULL REFERENCES vaults,
		device_id BLOB NOT NULL,
		signing_public_key BLOB NOT NULL,
		revoked INTEGER NOT NULL,
		PRIMARY KEY (vault_id, device_id)
	) STRICT, WITHOUT ROWID;
	CREATE TABLE head_statements (
		vault_id BLOB NOT NULL,
		device_id BLOB NOT NULL,
		seq INTEGER NOT NULL,
		statement BLOB NOT NULL,
		PRIMARY KEY (vault_id, device_id),
		FOREIGN KEY (vault_id, device_id) REFERENCES members
	) STRICT, WITHOUT ROWID;
	CREATE TABLE ephemeral (
		key BLOB PRIMARY KEY,
		value BLOB NOT NULL,
		expires_at INTEGER NOT NULL
	) STRICT, WITHOUT ROWID;
	CREATE INDEX ephemeral_by_expiry ON ephemeral (expires_at);
	PRAGMA user_version = ${SCHEMA_VERSION};
`;

export class SqliteStore implements VaultStore, EphemeralStore {
	protected readonly db: DatabaseSync;
	readonly #now: () => number;

	constructor(path: string, now: () => number) {
		this.db = new DatabaseSync(path);
		this.#now = now;
		// ST-3: NORMAL can lose a commit after a power loss, and so can macOS without fullfsync.
		this.db.exec(`
			PRAGMA busy_timeout = 5000;
			PRAGMA journal_mode = WAL;
			PRAGMA synchronous = FULL;
			PRAGMA fullfsync = 1;
			PRAGMA foreign_keys = ON;
		`);
		this.#transaction("BEGIN IMMEDIATE", () => {
			const version = this.db.prepare("PRAGMA user_version").get()?.["user_version"];
			if (version === 0) this.db.exec(SCHEMA);
			else if (version !== SCHEMA_VERSION) throw new Error("The database has an unknown schema version");
		});
	}

	close(): void {
		this.db.close();
	}

	#transaction<T>(begin: "BEGIN" | "BEGIN IMMEDIATE", body: () => T): T {
		this.db.exec(begin);
		try {
			const result = body();
			this.db.exec("COMMIT");
			return result;
		} catch (error) {
			if (this.db.isTransaction) this.db.exec("ROLLBACK");
			throw error;
		}
	}

	async createVault(
		vaultId: Uint8Array,
		genesis: StoredOperation,
		members: Member[],
	): Promise<"created" | "exists"> {
		return this.#transaction("BEGIN IMMEDIATE", () => {
			const { changes } = this.db
				.prepare("INSERT INTO vaults VALUES (?, ?, ?) ON CONFLICT DO NOTHING")
				.run(vaultId, genesis.seq, genesis.hash);
			if (changes === 0) return "exists";
			this.#insert(vaultId, [genesis], { added: members, revoked: [] });
			return "created";
		});
	}

	async append(
		vaultId: Uint8Array,
		expected: Head,
		operations: StoredOperation[],
		change: MembershipChange,
	): Promise<"committed" | "head_mismatch"> {
		const last = operations.at(-1);
		if (!last) throw new RangeError("An append needs an operation");
		return this.#transaction("BEGIN IMMEDIATE", () => {
			const { changes } = this.db
				.prepare(
					"UPDATE vaults SET head_seq = ?, head_hash = ? WHERE vault_id = ? AND head_seq = ? AND head_hash = ?",
				)
				.run(last.seq, last.hash, vaultId, expected.seq, expected.hash);
			if (changes !== 1) return "head_mismatch";
			this.#insert(vaultId, operations, change);
			return "committed";
		});
	}

	#insert(vaultId: Uint8Array, operations: StoredOperation[], change: MembershipChange): void {
		const insertOperation = this.db.prepare("INSERT INTO operations VALUES (?, ?, ?, ?, ?, ?)");
		for (const { seq, hash, header, signature, payload } of operations) {
			insertOperation.run(vaultId, seq, hash, header, signature, payload);
		}
		const insertMember = this.db.prepare("INSERT INTO members VALUES (?, ?, ?, ?)");
		for (const { deviceId, signingPublicKey, revoked } of change.added) {
			insertMember.run(vaultId, deviceId, signingPublicKey, revoked ? 1 : 0);
		}
		const revoke = this.db.prepare("UPDATE members SET revoked = 1 WHERE vault_id = ? AND device_id = ?");
		for (const deviceId of change.revoked) revoke.run(vaultId, deviceId);
	}

	async readSnapshot(vaultId: Uint8Array, afterSeq: number, limits: PageLimits): Promise<Snapshot | null> {
		return this.#transaction("BEGIN", () => {
			const vault = this.db.prepare("SELECT * FROM vaults WHERE vault_id = ?").get(vaultId);
			if (!vault) return null;
			return {
				head: { seq: integer(vault, "head_seq"), hash: blob(vault, "head_hash") },
				members: this.db
					.prepare("SELECT * FROM members WHERE vault_id = ?")
					.all(vaultId)
					.map((row) => ({
						deviceId: blob(row, "device_id"),
						signingPublicKey: blob(row, "signing_public_key"),
						revoked: integer(row, "revoked") === 1,
					})),
				operations: this.#readOperations(vaultId, afterSeq, limits),
				headStatements: this.db
					.prepare("SELECT * FROM head_statements WHERE vault_id = ?")
					.all(vaultId)
					.map((row) => ({ deviceId: blob(row, "device_id"), statement: blob(row, "statement") })),
			};
		});
	}

	#readOperations(vaultId: Uint8Array, afterSeq: number, limits: PageLimits): StoredOperation[] {
		const rows = this.db
			.prepare("SELECT * FROM operations WHERE vault_id = ? AND seq > ? ORDER BY seq LIMIT ?")
			.iterate(vaultId, afterSeq, limits.maxOperations);
		const operations: StoredOperation[] = [];
		let payloadBytes = 0;
		for (const row of rows) {
			const payload = blob(row, "payload");
			payloadBytes += payload.length;
			if (operations.length > 0 && payloadBytes > limits.maxPayloadBytes) break;
			operations.push({
				seq: integer(row, "seq"),
				hash: blob(row, "hash"),
				header: blob(row, "header"),
				signature: blob(row, "signature"),
				payload,
			});
		}
		return operations;
	}

	async putHeadStatement(
		vaultId: Uint8Array,
		deviceId: Uint8Array,
		seq: number,
		statement: Uint8Array,
	): Promise<"stored" | "stale"> {
		const { changes } = this.db
			.prepare(
				`INSERT INTO head_statements VALUES (?, ?, ?, ?)
				ON CONFLICT DO UPDATE SET seq = excluded.seq, statement = excluded.statement
				WHERE excluded.seq >= head_statements.seq`,
			)
			.run(vaultId, deviceId, seq, statement);
		return changes === 1 ? "stored" : "stale";
	}

	async put(key: Uint8Array, value: Uint8Array, expiresAt: number): Promise<"stored" | "exists"> {
		return this.#transaction("BEGIN IMMEDIATE", () => {
			this.db.prepare("DELETE FROM ephemeral WHERE expires_at <= ?").run(this.#seconds());
			const { changes } = this.db
				.prepare("INSERT INTO ephemeral VALUES (?, ?, ?) ON CONFLICT DO NOTHING")
				.run(key, value, expiresAt);
			return changes === 1 ? "stored" : "exists";
		});
	}

	async take(key: Uint8Array): Promise<Uint8Array | null> {
		const row = this.db.prepare("DELETE FROM ephemeral WHERE key = ? RETURNING value, expires_at").get(key);
		return row && integer(row, "expires_at") > this.#seconds() ? blob(row, "value") : null;
	}

	async get(key: Uint8Array): Promise<Uint8Array | null> {
		const row = this.db
			.prepare("SELECT value FROM ephemeral WHERE key = ? AND expires_at > ?")
			.get(key, this.#seconds());
		return row ? blob(row, "value") : null;
	}

	#seconds(): number {
		return Math.floor(this.#now() / 1000);
	}
}

type Row = Record<string, SQLOutputValue>;

function blob(row: Row, column: string): Uint8Array {
	const value = row[column];
	if (!(value instanceof Uint8Array)) throw new TypeError(`${column} is not a blob`);
	return value;
}

function integer(row: Row, column: string): number {
	const value = row[column];
	if (typeof value !== "number") throw new TypeError(`${column} is not an integer`);
	return value;
}
