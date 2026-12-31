import { sha256, utf8 } from "../core/bytes.ts";
import type { Admission } from "../core/server.ts";

/** An operator mistake. The message is safe to print: it never quotes a value. */
export class ConfigError extends Error {
	override name = "ConfigError";
}

export async function readConfig(env: NodeJS.ProcessEnv) {
	return {
		origin: parseOrigin(env["SEIREI_SYNC_ORIGIN"]),
		host: parseText(env, "SEIREI_SYNC_HOST", "127.0.0.1"),
		port: parseInteger(env, "SEIREI_SYNC_PORT", 8787, 0, 65535),
		database: parseText(env, "SEIREI_SYNC_DATABASE", "seirei-sync.sqlite"),
		admission: await parseAdmission(env),
		ttls: {
			challengeSeconds: parseInteger(env, "SEIREI_SYNC_CHALLENGE_TTL", 60, 1, 60),
			sessionSeconds: parseInteger(env, "SEIREI_SYNC_SESSION_TTL", 900, 1, 900),
		},
		authRateLimit: parseInteger(env, "SEIREI_SYNC_AUTH_RATE_LIMIT", 60, 1, 1_000_000),
	};
}

function parseOrigin(value: string | undefined): string {
	const url = URL.parse(value ?? "");
	if (!url || !/^https?:$/.test(url.protocol) || url.origin !== value) {
		throw new ConfigError(
			"SEIREI_SYNC_ORIGIN must be the origin that clients use, such as https://sync.example.com, with no path and no default port",
		);
	}
	return value;
}

/** SQLite would open an empty path as a temporary database, and Node an empty host as every address. */
function parseText(env: NodeJS.ProcessEnv, name: string, fallback: string): string {
	const text = env[name] ?? fallback;
	if (text === "") throw new ConfigError(`${name} must not be empty`);
	return text;
}

function parseInteger(
	env: NodeJS.ProcessEnv,
	name: string,
	fallback: number,
	min: number,
	max: number,
): number {
	const text = env[name];
	if (text === undefined) return fallback;
	const value = Number(text);
	if (!/^\d+$/.test(text) || value < min || value > max) {
		throw new ConfigError(`${name} must be a whole number from ${min} to ${max}`);
	}
	return value;
}

async function parseAdmission(env: NodeJS.ProcessEnv): Promise<Admission> {
	const token = env["SEIREI_SYNC_ADMISSION_TOKEN"];
	const open = env["SEIREI_SYNC_OPEN_ADMISSION"];
	if (open !== undefined && open !== "true") {
		throw new ConfigError('SEIREI_SYNC_OPEN_ADMISSION must be "true" or not set');
	}
	if ((token === undefined) === (open === undefined)) {
		throw new ConfigError("Set either SEIREI_SYNC_ADMISSION_TOKEN or SEIREI_SYNC_OPEN_ADMISSION=true");
	}
	if (token === undefined) return { kind: "open" };
	// A character holds at most 4 bits in hexadecimal and 6 in base64.
	const bitsPerCharacter = /^[\da-f]*$/i.test(token) ? 4 : 6;
	if (!/^[\w.~+/-]+=*$/.test(token) || token.replace(/=+$/, "").length * bitsPerCharacter < 128) {
		throw new ConfigError(
			"SEIREI_SYNC_ADMISSION_TOKEN must hold at least 128 random bits in hexadecimal or base64",
		);
	}
	return { kind: "token", tokenHash: await sha256(utf8(token)) };
}
