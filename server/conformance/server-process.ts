import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import type { Target } from "./client.ts";

export type ServerProcess = {
	target: Target;
	/** Everything that the server wrote to stdout and stderr. */
	output: () => string;
	stop: (signal: "SIGTERM" | "SIGKILL") => Promise<void>;
};

export function temporaryDirectory(): { path: string; remove: () => void } {
	const path = mkdtempSync(join(tmpdir(), "seirei-sync-"));
	return { path, remove: () => rmSync(path, { recursive: true, force: true }) };
}

const mainPath = new URL("../src/node/main.ts", import.meta.url).pathname;

export async function startServer(
	directory: string,
	env: Record<string, string> = {},
	entry = mainPath,
): Promise<ServerProcess> {
	// Not the address that the server listens on, so a server that trusts `Host` fails.
	const origin = "https://sync.example.test";
	const admissionToken = randomBytes(16).toString("base64url");
	const child: ChildProcess = spawn(process.execPath, [entry], {
		env: {
			SEIREI_SYNC_ORIGIN: origin,
			SEIREI_SYNC_PORT: "0",
			SEIREI_SYNC_DATABASE: join(directory, "sync.sqlite"),
			SEIREI_SYNC_ADMISSION_TOKEN: admissionToken,
			SEIREI_SYNC_AUTH_RATE_LIMIT: "1000000",
			...env,
		},
		stdio: ["ignore", "pipe", "pipe"],
	});
	const exited = once(child, "exit");
	let output = "";
	child.stderr?.on("data", (chunk) => {
		output += chunk;
	});
	const port = await new Promise<number>((resolve, reject) => {
		void exited.then(() => reject(new Error(`The server stopped: ${output}`)));
		if (!child.stdout) return;
		createInterface(child.stdout).on("line", (line) => {
			output += `${line}\n`;
			const entry = JSON.parse(line);
			if (entry.event === "listening") resolve(entry.port);
		});
	});
	return {
		target: { fetch, baseUrl: `http://127.0.0.1:${port}`, origin, admissionToken },
		output: () => output,
		stop: async (signal) => {
			child.kill(signal);
			await exited;
		},
	};
}
