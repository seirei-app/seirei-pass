import {
	type Bytes,
	checked,
	concat,
	DecodeError,
	decodeBase64url,
	type Hash,
	isHash,
	isVaultId,
	type VaultId,
} from "./bytes.ts";
import { decodeOperation, type Operation } from "./codec.ts";
import { ApiError } from "./errors.ts";
import { parseJson, parseObject, parseSeq, parseString } from "./json.ts";

export const LIMITS = {
	max_payload_bytes: 256 * 1024,
	max_operations_per_append: 16,
	max_append_payload_bytes: 512 * 1024,
	max_page_payload_bytes: 1024 * 1024,
};
export const MAX_APPEND_BODY_BYTES = 1024 * 1024;
export const MAX_BODY_BYTES = 64 * 1024;
export const MAX_PAGE_OPERATIONS = 256;

export function checkQuery(query: URLSearchParams, allowed: string[]): void {
	const names = [...query.keys()];
	const isValid = names.every((name) => allowed.includes(name)) && new Set(names).size === names.length;
	if (!isValid) throw new ApiError("malformed_request");
}

export const bearerToken = (request: Request): string | null =>
	/^Bearer +([\w.~+/-]+=*)$/i.exec(request.headers.get("authorization") ?? "")?.[1] ?? null;

export async function readJson(request: Request, maxBytes: number): Promise<unknown> {
	const mediaType = request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
	const body = await readBody(request, maxBytes);
	if (mediaType !== "application/json") throw new ApiError("malformed_request");
	return parseJson(body);
}

async function readBody(request: Request, maxBytes: number): Promise<Bytes> {
	if (Number(request.headers.get("content-length")) > maxBytes) throw new ApiError("too_large");
	if (!request.body) return new Uint8Array();
	const chunks: Uint8Array[] = [];
	let size = 0;
	const reader = request.body.getReader();
	for (;;) {
		// A read fails when the client goes away, which is not a server fault.
		const { done, value } = await reader.read().catch(() => {
			throw new ApiError("malformed_request");
		});
		if (done) return concat(...chunks);
		size += value.length;
		if (size > maxBytes) {
			await reader.cancel();
			throw new ApiError("too_large");
		}
		chunks.push(value);
	}
}

export const parseBinary = (value: unknown): Bytes => decodeBase64url(parseString(value));

export function parseSizedBinary(value: unknown, size: number): Bytes {
	const bytes = parseBinary(value);
	if (bytes.length !== size) throw new DecodeError();
	return bytes;
}

export const parseVaultId = (params: string[]): VaultId => checked(parseBinary(params[0]), isVaultId);

export function parseDecimal(text: string | null): number {
	if (text === null || !/^(?:0|[1-9]\d*)$/.test(text)) throw new DecodeError();
	return parseSeq(Number(text));
}

export function parseHead(value: unknown): { seq: number; hash: Hash } {
	const head = parseObject(value, "seq", "hash");
	return { seq: parseSeq(head.seq), hash: checked(parseBinary(head.hash), isHash) };
}

export async function parseOperation(value: unknown): Promise<Operation> {
	const operation = parseObject(value, "header", "signature", "payload");
	const payload = parseBinary(operation.payload);
	if (payload.length > LIMITS.max_payload_bytes) throw new ApiError("too_large");
	return decodeOperation(parseBinary(operation.header), parseBinary(operation.signature), payload);
}

export async function parseBatch(value: unknown): Promise<[Operation, ...Operation[]]> {
	if (!Array.isArray(value)) throw new DecodeError();
	if (value.length > LIMITS.max_operations_per_append) throw new ApiError("too_large");
	const [first, ...rest] = await Promise.all(value.map(parseOperation));
	if (!first) throw new DecodeError();
	const batch: [Operation, ...Operation[]] = [first, ...rest];
	const payloadBytes = batch.reduce((total, { payload }) => total + payload.length, 0);
	if (payloadBytes > LIMITS.max_append_payload_bytes) throw new ApiError("too_large");
	return batch;
}
