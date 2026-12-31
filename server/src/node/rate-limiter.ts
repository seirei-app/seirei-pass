import type { RateLimiter } from "../core/server.ts";

const WINDOW_MS = 60_000;
const MAX_KEYS = 10_000;

/** Counts requests per key in fixed windows of one minute, in the memory of this process. */
export function createRateLimiter(maxPerWindow: number, now: () => number): RateLimiter {
	const counts = new Map<string, number>();
	let windowEnd = 0;
	return {
		async hit(key) {
			if (now() >= windowEnd) {
				counts.clear();
				windowEnd = now() + WINDOW_MS;
			}
			// When the map is full, all new keys share one count.
			const bucket = counts.has(key) || counts.size < MAX_KEYS ? key : "";
			const count = (counts.get(bucket) ?? 0) + 1;
			counts.set(bucket, count);
			return count > maxPerWindow ? Math.ceil((windowEnd - now()) / 1000) : null;
		},
	};
}
