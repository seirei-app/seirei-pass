export type Bytes = Uint8Array<ArrayBuffer>;

declare const brand: unique symbol;
export type Branded<Name extends string> = Bytes & { readonly [brand]: Name };
export type VaultId = Branded<"VaultId">;
export type DeviceId = Branded<"DeviceId">;
export type Hash = Branded<"Hash">;

/** The input is not the canonical encoding of any value. */
export class DecodeError extends Error {
	override name = "DecodeError";
}

export const isVaultId = (bytes: Bytes): bytes is VaultId =>
	bytes.length === 16 && bytes.some((byte) => byte !== 0);
export const isDeviceId = (bytes: Bytes): bytes is DeviceId => bytes.length === 32;
export const isHash = (bytes: Bytes): bytes is Hash => bytes.length === 32;

export function checked<T extends Bytes>(bytes: Bytes, guard: (bytes: Bytes) => bytes is T): T {
	if (!guard(bytes)) throw new DecodeError();
	return bytes;
}

export const utf8 = (text: string): Bytes => new TextEncoder().encode(text);

export function concat(...parts: Uint8Array[]): Bytes {
	const result = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
	let offset = 0;
	for (const part of parts) {
		result.set(part, offset);
		offset += part.length;
	}
	return result;
}

export function compareBytes(a: Uint8Array, b: Uint8Array): number {
	for (const [index, byte] of a.entries()) {
		const difference = byte - (b[index] ?? -1);
		if (difference !== 0) return difference;
	}
	return a.length - b.length;
}

export const equalBytes = (a: Uint8Array, b: Uint8Array): boolean => compareBytes(a, b) === 0;

export const toHex = (bytes: Uint8Array): string =>
	Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

export const sha256 = async (bytes: Bytes): Promise<Hash> =>
	checked(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), isHash);

export function encodeBase64url(bytes: Uint8Array): string {
	let binary = "";
	// A single call with every byte as an argument overflows the stack.
	for (let start = 0; start < bytes.length; start += 8192) {
		binary += String.fromCharCode(...bytes.subarray(start, start + 8192));
	}
	return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

// The last group leaves 4 or 2 unused bits, and they must be zero.
const canonicalTail = /^(?:[\w-][AQgw]|[\w-]{2}[AEIMQUYcgkosw048])?$/;

export function decodeBase64url(text: string): Bytes {
	const tail = text.slice(text.length - (text.length % 4));
	if (!/^[\w-]*$/.test(text) || !canonicalTail.test(tail)) throw new DecodeError();
	const binary = atob(text.replaceAll("-", "+").replaceAll("_", "/"));
	const bytes = new Uint8Array(binary.length);
	for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
	return bytes;
}
