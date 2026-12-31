import { type Bytes, DecodeError } from "./bytes.ts";

/**
 * Parses JSON and rejects duplicate keys, which `JSON.parse` silently merges. It also rejects every
 * escape: no valid request needs one, and `JSON.parse` in V8 14.6 can return a wrong name for an
 * escaped key.
 */
export function parseJson(bytes: Bytes): unknown {
	let text: string;
	let value: unknown;
	try {
		text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
		value = JSON.parse(text);
	} catch {
		throw new DecodeError();
	}
	if (text.includes("\\")) throw new DecodeError();
	// In valid JSON, each colon outside a string belongs to one member of the source.
	if (countColons(text) !== countKeys(value)) throw new DecodeError();
	return value;
}

function countColons(json: string): number {
	let colons = 0;
	let inString = false;
	for (const character of json) {
		if (character === '"') inString = !inString;
		else if (character === ":" && !inString) colons++;
	}
	return colons;
}

function countKeys(root: unknown): number {
	let keys = 0;
	// Not recursive, because the sender chooses the nesting depth.
	const pending = [root];
	while (pending.length > 0) {
		const value = pending.pop();
		if (typeof value !== "object" || value === null) continue;
		const children: unknown[] = Object.values(value);
		if (!Array.isArray(value)) keys += children.length;
		for (const child of children) pending.push(child);
	}
	return keys;
}

/** Returns the fields of an object that has exactly these keys. */
export function parseObject<Key extends string>(value: unknown, ...keys: Key[]): Record<Key, unknown> {
	if (typeof value !== "object" || value === null || Array.isArray(value)) throw new DecodeError();
	if (Object.keys(value).length !== keys.length || !hasKeys(value, keys)) throw new DecodeError();
	return value;
}

const hasKeys = <Key extends string>(value: object, keys: Key[]): value is Record<Key, unknown> =>
	keys.every((key) => Object.hasOwn(value, key));

export function parseString(value: unknown): string {
	if (typeof value !== "string") throw new DecodeError();
	return value;
}

export function parseSeq(value: unknown): number {
	if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw new DecodeError();
	return value;
}
