import type { Target } from "../conformance/client.ts";
import { sha256, utf8 } from "../src/core/bytes.ts";
import { createSyncServer, type RateLimiter, type RequestReport } from "../src/core/server.ts";
import type { SqliteStore } from "../src/node/sqlite.ts";

const allowAll: RateLimiter = { hit: async () => null };

export async function inProcess(store: SqliteStore, rateLimiter = allowAll) {
	const origin = "https://sync.example.test";
	const admissionToken = "test-admission-token";
	const reports: RequestReport[] = [];
	const server = createSyncServer({
		origin,
		admission: { kind: "token", tokenHash: await sha256(utf8(admissionToken)) },
		vaults: store,
		ephemeral: store,
		rateLimiter,
		now: Date.now,
		onRequest: (report) => reports.push(report),
	});
	const target: Target = {
		fetch: (url, init) => server(new Request(url, init), { clientAddress: "test" }),
		baseUrl: origin,
		origin,
		admissionToken,
	};
	return { target, reports };
}
