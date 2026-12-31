import { encodeBase64url } from "./bytes.ts";
import type { Head } from "./storage.ts";

const errors = {
	malformed_request: [400, "The request is malformed"],
	authentication_failed: [401, "Authentication failed"],
	session_expired: [401, "The session is missing or expired"],
	device_revoked: [403, "This device was revoked"],
	vault_not_found: [404, "The vault was not found"],
	unsupported_version: [404, "The protocol version is not supported"],
	head_mismatch: [409, "The head moved"],
	vault_exists: [409, "The vault ID is taken"],
	stale_statement: [409, "A newer head statement exists"],
	too_large: [413, "A limit was exceeded"],
	invalid_operation: [422, "The operation breaks a log rule"],
	rate_limited: [429, "Too many requests"],
	internal_error: [500, "Internal error"],
	unavailable: [503, "Storage is unavailable"],
} as const;

export type ErrorCode = keyof typeof errors;

type Details = { head?: Head; retryAfter?: number; cause?: unknown };

export class ApiError extends Error {
	readonly code: ErrorCode;
	readonly details: Details;

	constructor(code: ErrorCode, details: Details = {}) {
		super(code, { cause: details.cause });
		this.code = code;
		this.details = details;
	}
}

export const encodeHead = (head: Head) => ({ seq: head.seq, hash: encodeBase64url(head.hash) });

export function problemResponse({ code, details }: ApiError): Response {
	const [status, title] = errors[code];
	const body = {
		type: "about:blank",
		title,
		status,
		code,
		...(details.head && { head: encodeHead(details.head) }),
	};
	const headers = new Headers({ "Content-Type": "application/problem+json" });
	if (status === 401) headers.set("WWW-Authenticate", "Bearer");
	if (details.retryAfter !== undefined) headers.set("Retry-After", String(details.retryAfter));
	return new Response(JSON.stringify(body), { status, headers });
}
