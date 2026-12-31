import {
	type Bytes,
	checked,
	concat,
	DecodeError,
	type DeviceId,
	encodeBase64url,
	equalBytes,
	type Hash,
	isDeviceId,
	sha256,
	toHex,
	utf8,
	type VaultId,
} from "./bytes.ts";
import {
	computeDeviceId,
	DEVICE_ADD_KIND,
	decodeHeader,
	decodeHeadStatement,
	enc,
	encodeSessionMessage,
	type Operation,
	PROTOCOL_VERSION,
} from "./codec.ts";
import { isValidPublicKey, trustStoredPublicKey, verifySignature } from "./ed25519.ts";
import { ApiError, type ErrorCode, encodeHead, problemResponse } from "./errors.ts";
import { parseObject } from "./json.ts";
import {
	applyOperation,
	emptyLog,
	findMember,
	type LogMember,
	type LogState,
	type Members,
	membershipChange,
} from "./log.ts";
import {
	bearerToken,
	checkQuery,
	LIMITS,
	MAX_APPEND_BODY_BYTES,
	MAX_BODY_BYTES,
	MAX_PAGE_OPERATIONS,
	parseBatch,
	parseBinary,
	parseDecimal,
	parseHead,
	parseOperation,
	parseSizedBinary,
	parseVaultId,
	readJson,
} from "./request.ts";
import type {
	EphemeralStore,
	Head,
	MembershipChange,
	Snapshot,
	StoredOperation,
	VaultStore,
} from "./storage.ts";

const MAX_TTLS: Ttls = { challengeSeconds: 60, sessionSeconds: 15 * 60 };

type Ttls = { challengeSeconds: number; sessionSeconds: number };

export type Admission = { kind: "token"; tokenHash: Hash } | { kind: "open" };

export interface RateLimiter {
	/** Counts one request. Returns null to allow it, or the number of seconds to wait. */
	hit(key: string): Promise<number | null>;
}

/** Holds nothing that came from a request, so it is safe to log. */
export type RequestReport = {
	route: string;
	status: number;
	code?: ErrorCode;
	/** The class and code of an unexpected error. Its message could quote stored data. */
	fault?: string;
};

export type ServerOptions = {
	/** Scheme, host, and port that clients use, as `URL.origin` writes them. */
	origin: string;
	admission: Admission;
	vaults: VaultStore;
	ephemeral: EphemeralStore;
	rateLimiter: RateLimiter;
	now: () => number;
	ttls?: Ttls;
	onRequest: (report: RequestReport) => void;
};

type Call = { request: Request; params: string[]; query: URLSearchParams; clientAddress: string };
type Route = {
	method: string;
	template: string;
	query?: string[];
	handle: (call: Call) => Promise<Response>;
};

export function createSyncServer(options: ServerOptions) {
	const { origin, admission, vaults, ephemeral, rateLimiter, now, ttls = MAX_TTLS, onRequest } = options;
	for (const name of ["challengeSeconds", "sessionSeconds"] as const) {
		if (!(ttls[name] >= 1 && ttls[name] <= MAX_TTLS[name])) throw new RangeError(`Invalid TTL: ${name}`);
	}

	const routes: Route[] = [
		{ method: "GET", template: "/.well-known/seirei-sync", handle: describeServer },
		{ method: "POST", template: "/v1/auth/challenges", handle: createChallenge },
		{ method: "POST", template: "/v1/auth/sessions", handle: createSession },
		{ method: "DELETE", template: "/v1/auth/sessions/current", handle: endSession },
		{ method: "POST", template: "/v1/vaults", handle: createVault },
		{
			method: "GET",
			template: "/v1/vaults/{vault_id}/operations",
			query: ["after", "limit"],
			handle: fetchOperations,
		},
		{ method: "POST", template: "/v1/vaults/{vault_id}/operations", handle: appendOperations },
		{ method: "PUT", template: "/v1/vaults/{vault_id}/heads/{device_id}", handle: putHeadStatement },
	];

	return async (request: Request, client: { clientAddress: string }): Promise<Response> => {
		const url = new URL(request.url);
		const match = matchRoute(routes, request.method, url.pathname);
		let response: Response;
		let failure: ApiError | null = null;
		try {
			if (!match)
				throw new ApiError(isOtherVersion(url.pathname) ? "unsupported_version" : "malformed_request");
			checkQuery(url.searchParams, match.route.query ?? []);
			response = await match.route.handle({
				request,
				params: match.params,
				query: url.searchParams,
				clientAddress: client.clientAddress,
			});
		} catch (error) {
			failure = toApiError(error);
			response = problemResponse(failure);
		}
		response.headers.set("Cache-Control", "no-store");
		onRequest({
			route: match ? `${match.route.method} ${match.route.template}` : "unmatched",
			status: response.status,
			...(failure && { code: failure.code }),
			...(failure?.cause !== undefined && { fault: describeFault(failure.cause) }),
		});
		return response;
	};

	async function describeServer(): Promise<Response> {
		return Response.json({ protocol_versions: [PROTOCOL_VERSION], limits: LIMITS });
	}

	async function createChallenge({ request, clientAddress }: Call): Promise<Response> {
		await limitRate(clientAddress);
		const body = parseObject(await readJson(request, MAX_BODY_BYTES), "device_id");
		const deviceId = checked(parseBinary(body.device_id), isDeviceId);
		const challenge = crypto.getRandomValues(new Uint8Array(32));
		const expiresAt = await remember(await challengeKey(challenge), deviceId, ttls.challengeSeconds);
		return Response.json({ challenge: encodeBase64url(challenge), expires_at: expiresAt }, { status: 201 });
	}

	async function createSession({ request, clientAddress }: Call): Promise<Response> {
		await limitRate(clientAddress);
		const body = parseObject(
			await readJson(request, MAX_BODY_BYTES),
			"signing_public_key",
			"challenge",
			"signature",
		);
		const key = parseSizedBinary(body.signing_public_key, 32);
		const challenge = parseSizedBinary(body.challenge, 32);
		const signature = parseSizedBinary(body.signature, 64);
		// Consumed before any check, so that a failed attempt also uses it up.
		const expected = await fromStorage(ephemeral.take(await challengeKey(challenge)));
		const deviceId = await computeDeviceId(key);
		if (
			!expected ||
			!equalBytes(expected, deviceId) ||
			!isValidPublicKey(key) ||
			!(await verifySignature(key, encodeSessionMessage(origin, deviceId, challenge), signature))
		) {
			throw new ApiError("authentication_failed");
		}
		const token = encodeBase64url(crypto.getRandomValues(new Uint8Array(32)));
		const expiresAt = await remember(await sessionKey(token), deviceId, ttls.sessionSeconds);
		return Response.json({ session_token: token, expires_at: expiresAt }, { status: 201 });
	}

	async function endSession({ request }: Call): Promise<Response> {
		const token = bearerToken(request);
		if (!token || !(await fromStorage(ephemeral.take(await sessionKey(token))))) {
			throw new ApiError("session_expired");
		}
		return new Response(null, { status: 204 });
	}

	async function createVault({ request }: Call): Promise<Response> {
		await requireAdmission(request);
		const body = parseObject(await readJson(request, MAX_BODY_BYTES), "operation");
		const genesis = await parseOperation(body.operation);
		const { vaultId } = genesis.header;
		const before = emptyLog(vaultId);
		const after = await applyOperation(before, genesis);
		if (after === "invalid") throw new ApiError("invalid_operation");
		const { added } = membershipChange(before.members, after.members);
		const created = await fromStorage(vaults.createVault(vaultId, toStored(genesis), added));
		if (created === "exists") {
			const limits = { maxOperations: 1, maxPayloadBytes: LIMITS.max_payload_bytes };
			const existing = await fromStorage(vaults.readSnapshot(vaultId, 0, limits));
			const isReplay = existing?.operations.some((stored) => equalBytes(stored.hash, genesis.hash));
			if (!isReplay) throw new ApiError("vault_exists");
		}
		// The head of the genesis, not of the vault: the sender may have no access to the vault.
		return Response.json({ head: encodeHead(after.head) }, { status: created === "created" ? 201 : 200 });
	}

	async function fetchOperations({ request, params, query }: Call): Promise<Response> {
		const vaultId = parseVaultId(params);
		const deviceId = await requireSession(request);
		const after = parseDecimal(query.get("after"));
		const limit = query.has("limit") ? parseDecimal(query.get("limit")) : MAX_PAGE_OPERATIONS;
		if (limit < 1 || limit > MAX_PAGE_OPERATIONS) throw new ApiError("malformed_request");
		const { snapshot, members } = await readAsMember(vaultId, deviceId, after, limit);
		const last = snapshot.operations.at(-1);
		return Response.json({
			head: encodeHead(snapshot.head),
			operations: snapshot.operations.map((operation) => ({
				header: encodeBase64url(operation.header),
				signature: encodeBase64url(operation.signature),
				payload: encodeBase64url(operation.payload),
			})),
			has_more: last !== undefined && last.seq < snapshot.head.seq,
			head_statements: snapshot.headStatements
				.filter((stored) => findMember(members, copyDeviceId(stored.deviceId))?.revoked === false)
				.map(({ statement }) => ({
					statement: encodeBase64url(statement.subarray(0, -64)),
					signature: encodeBase64url(statement.subarray(-64)),
				})),
		});
	}

	async function appendOperations({ request, params }: Call): Promise<Response> {
		const vaultId = parseVaultId(params);
		const deviceId = await requireSession(request);
		const body = parseObject(await readJson(request, MAX_APPEND_BODY_BYTES), "expected_head", "operations");
		const expected = parseHead(body.expected_head);
		const batch = await parseBatch(body.operations);
		const newHead = checkChain(expected, batch);

		// A lost swap means that the head moved, and it never moves back. The second round then
		// ends at the comparison.
		for (let round = 0; round < 2; round++) {
			// The operation at the expected head, then those to compare with the batch. Both fit in
			// one page: 256 KiB and at most 512 KiB of payload.
			const { snapshot, members } = await readAsMember(
				vaultId,
				deviceId,
				Math.max(0, expected.seq - 1),
				1 + batch.length,
			);
			if (!equalHeads(snapshot.head, expected)) {
				const stored = new Map(snapshot.operations.map(({ seq, hash }) => [seq, hash]));
				const isReplay = batch.every(({ header, hash }) => {
					const storedHash = stored.get(header.seq);
					return storedHash !== undefined && equalBytes(storedHash, hash);
				});
				if (!isReplay) throw new ApiError("head_mismatch", { head: snapshot.head });
				return Response.json({ head: encodeHead(snapshot.head) });
			}
			const headOperation = snapshot.operations[0];
			if (!headOperation) throw new Error("The operation at the head is missing");
			const { epoch } = decodeHeader(new Uint8Array(headOperation.header));
			const change = await validateBatch({ vaultId, head: expected, epoch, members }, batch);
			const result = await fromStorage(vaults.append(vaultId, expected, batch.map(toStored), change));
			if (result === "committed") return Response.json({ head: encodeHead(newHead) }, { status: 201 });
		}
		throw new ApiError("unavailable");
	}

	async function putHeadStatement({ request, params }: Call): Promise<Response> {
		const vaultId = parseVaultId(params);
		const pathDeviceId = checked(parseBinary(params[1]), isDeviceId);
		const deviceId = await requireSession(request);
		const body = parseObject(await readJson(request, MAX_BODY_BYTES), "statement", "signature");
		const statementBytes = parseBinary(body.statement);
		const signature = parseSizedBinary(body.signature, 64);
		const statement = decodeHeadStatement(statementBytes);
		if (statement.protocolVersion !== PROTOCOL_VERSION || !equalBytes(statement.vaultId, vaultId)) {
			throw new ApiError("malformed_request");
		}
		const { snapshot, member } = await readAsMember(vaultId, deviceId, Math.max(0, statement.seq - 1), 1);
		if (
			!equalBytes(pathDeviceId, deviceId) ||
			!equalBytes(statement.deviceId, deviceId) ||
			!(await verifySignature(member.signingPublicKey, enc("head-statement", statementBytes), signature))
		) {
			throw new ApiError("authentication_failed");
		}
		const operation = snapshot.operations[0];
		if (operation?.seq !== statement.seq || !equalBytes(operation.hash, statement.headHash)) {
			throw new ApiError("head_mismatch", { head: snapshot.head });
		}
		const stored = concat(statementBytes, signature);
		const result = await fromStorage(vaults.putHeadStatement(vaultId, deviceId, statement.seq, stored));
		if (result === "stale") throw new ApiError("stale_statement");
		return new Response(null, { status: 204 });
	}

	async function limitRate(clientAddress: string): Promise<void> {
		const retryAfter = await rateLimiter.hit(clientAddress);
		if (retryAfter !== null) throw new ApiError("rate_limited", { retryAfter });
	}

	async function remember(key: Bytes, deviceId: DeviceId, ttlSeconds: number): Promise<number> {
		const expiresAt = Math.floor(now() / 1000) + ttlSeconds;
		const result = await fromStorage(ephemeral.put(key, deviceId, expiresAt));
		if (result === "exists") throw new Error("Two random values are equal");
		return expiresAt;
	}

	async function requireSession(request: Request): Promise<DeviceId> {
		const token = bearerToken(request);
		const deviceId = token && (await fromStorage(ephemeral.get(await sessionKey(token))));
		if (!deviceId) throw new ApiError("session_expired");
		return copyDeviceId(deviceId);
	}

	async function requireAdmission(request: Request): Promise<void> {
		if (admission.kind === "open") return;
		// Comparing hashes hides how much of a wrong token was right.
		const hash = await sha256(utf8(bearerToken(request) ?? ""));
		if (!equalBytes(hash, admission.tokenHash)) throw new ApiError("authentication_failed");
	}

	/** Reads one snapshot and checks membership in it. A stranger cannot tell if the vault exists. */
	async function readAsMember(vaultId: VaultId, deviceId: DeviceId, afterSeq: number, maxOperations: number) {
		const limits = { maxOperations, maxPayloadBytes: LIMITS.max_page_payload_bytes };
		const snapshot = await fromStorage(vaults.readSnapshot(vaultId, afterSeq, limits));
		const members = loadMembers(snapshot);
		const member = findMember(members, deviceId);
		if (!snapshot || !member) throw new ApiError("vault_not_found");
		if (member.revoked) throw new ApiError("device_revoked");
		return { snapshot, members, member };
	}
}

export type SyncServer = ReturnType<typeof createSyncServer>;

function matchRoute(routes: Route[], method: string, pathname: string) {
	const segments = pathname.split("/");
	for (const route of routes) {
		const template = route.template.split("/");
		const matches =
			route.method === method &&
			template.length === segments.length &&
			template.every((part, index) => part.startsWith("{") || part === segments[index]);
		if (matches) return { route, params: segments.filter((_, index) => template[index]?.startsWith("{")) };
	}
	return null;
}

const isOtherVersion = (pathname: string): boolean => /^\/v(?!1(?:\/|$))\d+(?:\/|$)/.test(pathname);

function toApiError(error: unknown): ApiError {
	if (error instanceof ApiError) return error;
	if (error instanceof DecodeError) return new ApiError("malformed_request");
	return new ApiError("internal_error", { cause: error });
}

function describeFault(cause: unknown): string {
	if (!(cause instanceof Error)) return typeof cause;
	return "code" in cause ? `${cause.name} ${cause.code}` : cause.name;
}

/** ST-9: a failed storage call has an unknown result, so the client must retry the same bytes. */
async function fromStorage<T>(call: Promise<T>): Promise<T> {
	try {
		return await call;
	} catch (cause) {
		throw new ApiError("unavailable", { cause });
	}
}

// The first byte keeps the two kinds of secrets apart in one store.
const challengeKey = async (challenge: Bytes): Promise<Bytes> =>
	concat(Uint8Array.of(1), await sha256(challenge));
const sessionKey = async (token: string): Promise<Bytes> =>
	concat(Uint8Array.of(2), await sha256(utf8(token)));

/** Step 2 of an append. Returns the head after the batch. */
function checkChain(expected: LogState["head"], batch: Operation[]): LogState["head"] {
	let head = expected;
	for (const { header, hash } of batch) {
		if (!equalHeads(head, { seq: header.seq - 1, hash: header.prevHash })) {
			throw new ApiError("invalid_operation");
		}
		head = { seq: header.seq, hash };
	}
	return head;
}

/** Step 4 of an append. Returns how the batch changes the membership. */
async function validateBatch(before: LogState, batch: Operation[]): Promise<MembershipChange> {
	// The protocol allows one `device_add` in a batch, because its key check is expensive.
	if (batch.filter(({ header }) => header.kind === DEVICE_ADD_KIND).length > 1)
		throw new ApiError("invalid_operation");
	let state = before;
	for (const operation of batch) {
		const next = await applyOperation(state, operation);
		if (next === "invalid") throw new ApiError("invalid_operation");
		state = next;
	}
	return membershipChange(before.members, state.members);
}

const equalHeads = (a: Head, b: Head): boolean => a.seq === b.seq && equalBytes(a.hash, b.hash);

const toStored = ({ header, headerBytes, hash, signature, payload }: Operation): StoredOperation => ({
	seq: header.seq,
	hash,
	header: headerBytes,
	signature,
	payload,
});

const copyDeviceId = (stored: Uint8Array): DeviceId => checked(new Uint8Array(stored), isDeviceId);

function loadMembers(snapshot: Snapshot | null): Members {
	const members = (snapshot?.members ?? []).map((stored): [string, LogMember] => {
		const deviceId = copyDeviceId(stored.deviceId);
		const signingPublicKey = trustStoredPublicKey(stored.signingPublicKey);
		return [toHex(deviceId), { deviceId, signingPublicKey, revoked: stored.revoked }];
	});
	return new Map(members);
}
