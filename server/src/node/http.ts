import {
	createServer,
	type IncomingMessage,
	type Server,
	type ServerResponse,
	STATUS_CODES,
} from "node:http";
import type { Duplex } from "node:stream";
import { ApiError, problemResponse } from "../core/errors.ts";
import type { SyncServer } from "../core/server.ts";

/** Connects the core to `node:http`. The configured origin replaces the `Host` header. */
export function createHttpServer(origin: string, handle: SyncServer): Server {
	const answer = (incoming: IncomingMessage, outgoing: ServerResponse): void => {
		handle(toRequest(origin, incoming), { clientAddress: incoming.socket.remoteAddress ?? "" })
			.then((response) => send(response, outgoing))
			.catch(() => outgoing.destroy());
	};
	// Node discards the rest of a body that the core refused to read. The timeout ends an endless one.
	const options = { requestTimeout: 60_000, headersTimeout: 10_000, requireHostHeader: false };
	return createServer(options, answer)
		.on("checkExpectation", answer)
		.on("clientError", (error, socket) => void refuse(error, socket));
}

/** Answers input that is not HTTP. Node's own answer has no `Cache-Control` and no error body. */
async function refuse(error: NodeJS.ErrnoException, socket: Duplex): Promise<void> {
	const response = problemResponse(
		new ApiError(error.code === "HPE_HEADER_OVERFLOW" ? "too_large" : "malformed_request"),
	);
	const body = await response.text();
	if (!socket.writable) {
		socket.destroy();
		return;
	}
	const head = [
		`HTTP/1.1 ${response.status} ${STATUS_CODES[response.status]}`,
		"Connection: close",
		"Cache-Control: no-store",
		`Content-Type: ${response.headers.get("Content-Type")}`,
		`Content-Length: ${Buffer.byteLength(body)}`,
	];
	socket.end(`${head.join("\r\n")}\r\n\r\n${body}`, () => socket.destroy());
}

function toRequest(origin: string, incoming: IncomingMessage): Request {
	const { method = "GET", url = "/", headers } = incoming;
	// A target such as "*" or "http://other/" is not a path, and no route matches "/".
	const target = origin + (url.startsWith("/") ? url : "/");
	const init: RequestInit = { method, headers: pickHeaders(headers) };
	if (method !== "GET" && method !== "HEAD") {
		init.body = toStream(incoming);
		init.duplex = "half";
	}
	try {
		return new Request(target, init);
	} catch {
		// `Request` refuses methods such as TRACE. An uncaught error here would end the process.
		return new Request(origin);
	}
}

function pickHeaders(headers: IncomingMessage["headers"]): Headers {
	const picked = new Headers();
	for (const name of ["authorization", "content-length", "content-type"] as const) {
		const value = headers[name];
		if (value !== undefined) picked.set(name, value);
	}
	return picked;
}

/**
 * `Readable.toWeb` stops reading on cancel, so a client that is still sending a refused body would
 * stall. This stream reads nothing before the core asks, and it discards the rest on cancel.
 */
function toStream(incoming: IncomingMessage): ReadableStream<Uint8Array> {
	const chunks = incoming.iterator({ destroyOnReturn: false });
	return new ReadableStream(
		{
			async pull(controller) {
				const { done, value } = await chunks.next();
				if (done) controller.close();
				else controller.enqueue(value);
			},
			async cancel() {
				await chunks.return?.();
				incoming.resume();
			},
		},
		{ highWaterMark: 0 },
	);
}

async function send(response: Response, outgoing: ServerResponse): Promise<void> {
	const body = new Uint8Array(await response.arrayBuffer());
	if (response.status !== 204) outgoing.setHeader("Content-Length", body.length);
	outgoing.writeHead(response.status, Object.fromEntries(response.headers));
	outgoing.end(body);
}
