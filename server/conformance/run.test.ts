import { after, before, describe, test } from "node:test";
import { type ServerProcess, startServer, temporaryDirectory } from "./server-process.ts";
import { type Context, suite } from "./suite.ts";

const directories = [temporaryDirectory(), temporaryDirectory()] as const;
let context: Context;

before(async () => {
	const start = (index: 0 | 1, env = {}): Promise<ServerProcess> => startServer(directories[index].path, env);
	const shortTtls = { SEIREI_SYNC_CHALLENGE_TTL: "3", SEIREI_SYNC_SESSION_TTL: "3" };
	const [server, shortLived] = await Promise.all([start(0), start(1, shortTtls)]);
	context = { server, shortLived };
});

after(async () => {
	await Promise.all([context.server.stop("SIGTERM"), context.shortLived.stop("SIGTERM")]);
	for (const directory of directories) directory.remove();
});

// Concurrent, because the expiry checks mostly wait.
describe("Conformance", { concurrency: true }, () => {
	for (const [group, checks] of Object.entries(suite)) {
		describe(`Conformance: ${group}`, () => {
			for (const [name, run] of Object.entries(checks)) test(name, () => run(context));
		});
	}
});
