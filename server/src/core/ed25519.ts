import { type Branded, type Bytes, toHex } from "./bytes.ts";

/** A key that passed K1 to K4 of the Ed25519 verification rule. */
export type CheckedPublicKey = Branded<"CheckedPublicKey">;

const P = 2n ** 255n - 19n;
export const L = 2n ** 252n + 27742317777372353535851937790883648493n;

// This arithmetic handles public data only, so it does not need constant time.
const mod = (value: bigint): bigint => ((value % P) + P) % P;

function power(base: bigint, exponent: bigint): bigint {
	let result = 1n;
	for (let square = base, rest = exponent; rest > 0n; rest >>= 1n) {
		if (rest & 1n) result = (result * square) % P;
		square = (square * square) % P;
	}
	return result;
}

export const D = mod(-121665n * power(121666n, P - 2n));
export const SQRT_MINUS_1 = power(2n, (P - 1n) / 4n);

/** Extended coordinates: x = X/Z, y = Y/Z, xy = T/Z. */
type Point = { X: bigint; Y: bigint; Z: bigint; T: bigint };
const IDENTITY: Point = { X: 0n, Y: 1n, Z: 1n, T: 0n };

/** RFC 8032, section 5.1.4. The formula is complete, so it also doubles. */
function add(a: Point, b: Point): Point {
	const A = mod((a.Y - a.X) * (b.Y - b.X));
	const B = mod((a.Y + a.X) * (b.Y + b.X));
	const C = mod(2n * D * a.T * b.T);
	const E = 2n * a.Z * b.Z;
	return {
		X: mod((B - A) * (E - C)),
		Y: mod((E + C) * (B + A)),
		Z: mod((E - C) * (E + C)),
		T: mod((B - A) * (B + A)),
	};
}

export function multiply(scalar: bigint, point: Point): Point {
	let result = IDENTITY;
	for (let double = point, rest = scalar; rest > 0n; rest >>= 1n) {
		if (rest & 1n) result = add(result, double);
		double = add(double, double);
	}
	return result;
}

export const isIdentity = (point: Point): boolean => point.X === 0n && point.Y === point.Z;

const littleEndian = (bytes: Bytes): bigint => BigInt(`0x${toHex(bytes.toReversed())}`);

const readY = (encoded: Bytes): bigint => littleEndian(encoded) & (2n ** 255n - 1n);

/** RFC 8032, section 5.1.3. Enforces K1 to K3. */
export function decodePoint(encoded: Bytes): Point | null {
	if (encoded.length !== 32) return null;
	const y = readY(encoded);
	if (y >= P) return null;
	const u = mod(y * y - 1n);
	const v = mod(D * y * y + 1n);
	let x = mod(u * v ** 3n * power(mod(u * v ** 7n), (P - 5n) / 8n));
	const check = mod(v * x * x);
	if (check === mod(-u)) x = mod(x * SQRT_MINUS_1);
	else if (check !== u) return null;
	const sign = littleEndian(encoded) >> 255n;
	if (x === 0n && sign === 1n) return null;
	if ((x & 1n) !== sign) x = P - x;
	return { X: x, Y: y, Z: 1n, T: mod(x * y) };
}

export function isValidPublicKey(key: Bytes): key is CheckedPublicKey {
	const point = decodePoint(key);
	return point !== null && !isIdentity(point) && isIdentity(multiply(L, point));
}

/** Only for a key that the server stored after `isValidPublicKey` accepted it. */
export const trustStoredPublicKey = (key: Uint8Array): CheckedPublicKey =>
	new Uint8Array(key) as CheckedPublicKey;

export const SMALL_ORDER_ENCODINGS: ReadonlySet<string> = new Set([
	"0100000000000000000000000000000000000000000000000000000000000000",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0000000000000000000000000000000000000000000000000000000000000080",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
	"0100000000000000000000000000000000000000000000000000000000000080",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
]);

/** Checks S2 to S6. The type of the key proves S1. */
export async function verifySignature(
	key: CheckedPublicKey,
	message: Bytes,
	signature: Bytes,
): Promise<boolean> {
	if (signature.length !== 64) return false;
	const R = signature.slice(0, 32);
	if (littleEndian(signature.slice(32)) >= L) return false;
	if (readY(R) >= P || SMALL_ORDER_ENCODINGS.has(toHex(R))) return false;
	try {
		const imported = await crypto.subtle.importKey("raw", key, "Ed25519", false, ["verify"]);
		return await crypto.subtle.verify("Ed25519", imported, signature, message);
	} catch {
		return false;
	}
}
