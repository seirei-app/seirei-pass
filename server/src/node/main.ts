import { createSyncServer } from "../core/server.ts";
import { ConfigError, readConfig } from "./config.ts";
import { createHttpServer } from "./http.ts";
import { createRateLimiter } from "./rate-limiter.ts";
import { SqliteStore } from "./sqlite.ts";

const log = (entry: object): boolean => process.stdout.write(`${JSON.stringify(entry)}\n`);

const config = await readConfig(process.env).catch((error: unknown) => {
	if (!(error instanceof ConfigError)) throw error;
	process.stderr.write(`${error.message}\n`);
	process.exit(1);
});

const store = new SqliteStore(config.database, Date.now);
const server = createHttpServer(
	config.origin,
	createSyncServer({
		origin: config.origin,
		admission: config.admission,
		vaults: store,
		ephemeral: store,
		rateLimiter: createRateLimiter(config.authRateLimit, Date.now),
		now: Date.now,
		ttls: config.ttls,
		onRequest: log,
	}),
);

server.listen(config.port, config.host, () => {
	const address = server.address();
	if (address && typeof address === "object") {
		log({ event: "listening", address: address.address, port: address.port });
	}
});

for (const signal of ["SIGTERM", "SIGINT"] as const) {
	process.once(signal, () => {
		server.close(() => store.close());
		setTimeout(() => server.closeAllConnections(), 10_000).unref();
	});
}
