# Sync protocol

This page is the normative specification of the Seirei Pass sync protocol, version 1. It defines what the app and the optional sync server send, accept, and reject.

**Nothing on this page is implemented.** The specification is a proposal until its pull request is merged. Decisions that belong to Guilherme are listed in [Open questions](#open-questions) and are not assumed here.

- [Conventions](#conventions)
- [Roles and trust](#roles-and-trust)
- [Operation log](#operation-log)
- [Ed25519 verification rule](#ed25519-verification-rule)
- [HTTP API](#http-api)
- [Authentication](#authentication)
- [Rollback and fork detection](#rollback-and-fork-detection)
- [Device enrollment](#device-enrollment)
- [Device revocation and key rotation](#device-revocation-and-key-rotation)
- [Conflict resolution](#conflict-resolution)
- [Metadata](#metadata)
- [Storage adapter contract](#storage-adapter-contract)
- [Conformance suite](#conformance-suite)
- [Invariants for the TLA+ model](#invariants-for-the-tla-model)
- [Open questions](#open-questions)
- [Evidence](#evidence)

## Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all capitals, as shown here.

| Term | Meaning |
| --- | --- |
| Client | The desktop app on one device |
| Server | Any deployment of the sync server |
| Operation | One signed entry in a vault's log |
| Head | The `seq` and `operation_hash` of the last operation in a log |
| Member | A device that the log has added and has not revoked |
| Epoch | The period in which one vault key encrypts new data |
| Item version | One saved state of one item, or its deletion |

`SHA-256` and `SHA-512` are the FIPS 180-4 functions. `base64url` is the unpadded URL-safe alphabet of [RFC 4648, section 5](https://www.rfc-editor.org/rfc/rfc4648#section-5).

`enc(...)` is the canonical, deterministic byte encoding that `docs/specs/vault-format.md` defines. This page names the fields and their order of meaning. It does not define their bytes.

### Requirements on the vault format

This protocol is secure only if `docs/specs/vault-format.md` provides the following:

- **VF-1.** `enc` is injective and deterministic. A decoder rejects every input that is not the exact canonical encoding of the decoded value.
- **VF-2.** `enc` includes a label that is different for each kind of signed or hashed structure. The labels on this page are `operation`, `operation-hash`, `head-statement`, `head-code`, `session`, `device-id`, `enrollment`, `enrollment-request-code`, and `enrollment-code`, each prefixed with `seirei-pass/sync/v1/`.
- **VF-3.** A key package wraps an epoch's vault key to one device's key-agreement public key. It is bound to the vault ID, the epoch, and the recipient device ID. [HPKE](https://www.rfc-editor.org/rfc/rfc9180) is a candidate.
- **VF-4.** A device that is not a recipient of the new epoch's key packages cannot derive the new vault key from anything it holds. A shared account key that wraps vault keys does not meet this requirement by itself.
- **VF-5.** The associated data of an encrypted change set covers the vault ID, the epoch, and the author's device ID. It does not cover `seq` or `prev_hash`, because a client signs a change set again when it loses a race.
- **VF-6.** Local storage can commit new log entries, merged items, and the sync state in one atomic write.

## Roles and trust

The server is an untrusted store. It keeps encrypted, signed operations in order and returns them. It does not merge, decrypt, or interpret vault data.

- The client MUST NOT send plaintext, a vault key, an account key, an item key, a private key, the master password, the Secret Key, or any value derived from the master password.
- The client MUST treat every server response as hostile input. A `200` status is a claim, not evidence.
- The client MUST verify every operation itself before it uses the operation, even if the server claims to have verified it.
- Every feature except sync MUST work without a server. A sync failure MUST NOT block reading or editing the local vault.
- The server SHOULD verify what it stores, as [Append](#append-operations) describes. Those checks protect availability and storage. No client relies on them.

The [threat model](../threat-model.md) describes the adversaries. This protocol assumes the strongest server in it, one that reads, drops, delays, reorders, replays, and changes data, and that shows different histories to different devices.

The server can always refuse service or delete its copy. The protocol does not prevent that.

## Operation log

Each vault has one append-only log. `seq` starts at 1 and increases by exactly 1. The log is a total order, and each operation commits to the whole history before it.

### Operation structure

An operation has three parts: a header, a signature over the header, and a payload.

| Header field | Type | Rule |
| --- | --- | --- |
| `protocol_version` | unsigned 16-bit | MUST be 1. |
| `vault_id` | 16 random bytes | MUST match the log. |
| `seq` | unsigned 64-bit | MUST be the previous `seq` plus 1. MUST NOT exceed 2^53 - 1, so that JSON numbers are exact. |
| `prev_hash` | 32 bytes | `operation_hash` of the previous operation. All zero bytes when `seq` is 1. |
| `kind` | unsigned 8-bit | One of the [kinds](#operation-kinds). |
| `epoch` | unsigned 32-bit | The epoch in force after this operation. |
| `device_id` | 32 bytes | The author. MUST be a member at `seq` minus 1, except in `genesis`. |
| `payload_length` | unsigned 32-bit | Exact length of the payload in bytes. |
| `payload_hash` | 32 bytes | `SHA-256(payload)`. |

The derived values are:

```text
device_id       = SHA-256(enc("device-id", signing_public_key))
signature       = Ed25519-Sign(device signing key, enc("operation", header))
operation_hash  = SHA-256(enc("operation-hash", header, signature))
head            = (seq, operation_hash) of the last operation
```

`device_id` is derived from the key so that nobody can register another device's ID with a different key. `operation_hash` covers the signature so that a head commits to every stored byte.

The signature covers the hash of the payload, not the payload. A verifier MUST check `payload_length` and `payload_hash` before it uses the payload.

### Operation kinds

| Value | Kind | Payload | `epoch` |
| --- | --- | --- | --- |
| 1 | `genesis` | First device record and its key package | 1 |
| 2 | `data` | One encrypted [change set](#change-sets) | Unchanged |
| 3 | `device_add` | New device record and its key packages | Unchanged |
| 4 | `epoch_change` | Revoked device IDs, possibly none, and one key package for each remaining member | Previous value plus 1 |

A **device record** holds the signing public key and the key-agreement public key. Its `device_id` is computed, never sent as an independent value. A device name is personal data, so it MUST travel only inside an encrypted change set.

The server can read the payload of kinds 1, 3, and 4. They hold only public keys, device IDs, and wrapped keys. A verifier MUST reject an unknown `kind`.

### Log validity

A log is valid when every operation passes all of these checks, in order:

1. The header is canonical, and every header rule above holds.
2. The payload matches `payload_length` and `payload_hash`.
3. The author is a member after the operation at `seq` minus 1. For `genesis`, the author is the device in the payload.
4. The signature passes the [Ed25519 verification rule](#ed25519-verification-rule).
5. The rules for the kind hold:
   - `genesis` appears only at `seq` 1, and `seq` 1 is always `genesis`.
   - `device_add` adds exactly one device. Its public key passes the key check. Its `device_id` has never appeared in this log, so a revoked device returns only with new keys. It has exactly one key package for each epoch from 1 to the current one.
   - `epoch_change` revokes only current members and does not revoke its own author. It has exactly one key package for each remaining member.

Validity depends only on the log. It MUST NOT depend on the verifier's clock, on the server, or on whether a payload decrypts. Two correct verifiers therefore always agree.

A client that finds an invalid operation MUST NOT apply it or any later operation. It enters the [frozen state](#what-the-client-does).

## Ed25519 verification rule

Every Ed25519 signature in this protocol is checked by this one rule. This applies to operations, head statements, and session requests, on the client and on the server.

Let `p = 2^255 - 19`, let `L = 2^252 + 27742317777372353535851937790883648493`, let `B` be the base point, and let `O` be the identity.

### Key check

A public key `A` is valid only if all of these conditions hold:

- **K1.** It is exactly 32 bytes long.
- **K2.** The integer that remains after bit 255 is cleared is less than `p`.
- **K3.** It decodes to a curve point under [RFC 8032, section 5.1.3](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.3). An encoding with `x = 0` and the sign bit set is rejected.
- **K4.** The point is in the prime-order subgroup and is not the identity: `[L]A = O` and `A != O`.

K4 rejects small-order and mixed-order keys. An implementation MUST run the key check when a key enters the log, and MAY cache the result for those exact bytes.

### Signature check

A signature over message `M` is valid only if all of these conditions hold:

- **S1.** The public key passes the key check.
- **S2.** The signature is exactly 64 bytes long. Its first half is `R` and its second half is the little-endian integer `S`.
- **S3.** `S < L`.
- **S4.** `R` satisfies K2 and K3.
- **S5.** `R` does not have small order: `[8]R != O`.
- **S6.** `[S]B = R + [k]A`, where `k = SHA-512(R || A || M) mod L`. The hash input uses `R` and `A` exactly as received. The equation is **not** multiplied by the cofactor.

The scheme is pure Ed25519, without a context or a prehash. Verifiers MUST NOT use batch verification, because it can accept signatures that S6 rejects. Any failure, including an exception from a crypto library, means "invalid".

### How to implement the rule on each platform

No native verifier that we tested enforces the complete rule. The app and the server MUST put these checks around the native call:

1. Check the lengths.
2. Run the key check, or find its cached result.
3. Reject `S >= L`.
4. Reject `R` if it is one of the [small-order encodings](#small-order-encodings) or if it fails K2.
5. Call the native verifier, which MUST use the cofactorless equation.

With a prime-order `A`, S6 forces `R` into the prime-order subgroup. The only small-order `R` left is the identity, and the difference between reducing and not reducing `k` disappears. That is why a key check that runs once makes the native verifiers agree.

| Platform | Native behavior | What the wrapper adds |
| --- | --- | --- |
| Node, WebCrypto | Rejects small-order `A` and `R`. Accepts mixed-order `A`. | K4 |
| Bun, WebCrypto | Accepts small-order `A`, also in non-canonical form, and `R = O`. Accepts mixed-order `A`. | K2, K3, K4, S5 |
| Deno, WebCrypto | Accepts small-order `A` and `R = O`. Accepts mixed-order `A`. | K4, S5 |
| Cloudflare Workers without `webcrypto_ed25519_spec_verify` | Same as Bun. Throws on a wrong signature length. | K2, K3, K4, S2, S5 |
| Cloudflare Workers with `webcrypto_ed25519_spec_verify` | Same as Node | K4 |
| BLOOD 0.0.28, `std.crypto.ed25519_verify` | Enforces K1 to K4 on every call. Accepts `R = O`. | S5 |
| BLOOD 0.0.28, `crypto.awslc` | Not tested. Its [documentation](https://github.com/anomalyco/blood/blob/v0.0.28/pkg/crypto/awslc/README.md#ed25519-strictness-vs-cryptounaudited) says that callers must validate small-order, mixed-order, and non-canonical keys. | K2, K3, K4, S5 |

[Evidence](#evidence) says how these results were measured.

Cloudflare turns the flag on by default for compatibility dates from [2027-01-12](https://developers.cloudflare.com/workers/configuration/compatibility-flags/#ed25519-cryptosubtleverify-returns-false-for-small-order-points-and-wrong-length-signatures). It covers small-order points and signature length, and it does not reject mixed-order keys. The Workers deployment SHOULD set `webcrypto_ed25519_spec_verify` explicitly. The server MUST run the wrapper whether or not the flag is set.

### Why this rule

- **RFC 8032 alone is not one rule.** [Section 5.1.7](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.7) gives the cofactored equation and says that the cofactorless one is "sufficient, but not required". Two verifiers can both follow it and still disagree.
- **WebCrypto already requires the cofactorless equation** and the [small-order checks](https://w3c.github.io/webcrypto/#ed25519-operations-verify). The specification notes that [not all implementations perform them](https://github.com/w3c/webcrypto/issues/423).
- **ZIP 215 does not fit.** [ZIP 215](https://zips.z.cash/zip-0215) requires the cofactored equation, forbids the cofactorless one, and accepts non-canonical encodings. No WebCrypto verifier can implement it, so the server would need its own curve arithmetic for every signature.
- **K4 goes beyond WebCrypto** because `std.crypto` in BLOOD rejects mixed-order keys and WebCrypto accepts them. Without K4, a server could accept an operation that every app rejects, and that log would be unusable.

Honest key generation always produces a key that passes K4, so the rule costs honest devices nothing.

### Small-order encodings

These 14 byte strings are all the encodings of the eight small-order points. The six marked "no" are non-canonical.

| Encoding (hex) | Canonical |
| --- | --- |
| `0100000000000000000000000000000000000000000000000000000000000000` | Yes, the identity |
| `ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` | Yes |
| `0000000000000000000000000000000000000000000000000000000000000000` | Yes |
| `0000000000000000000000000000000000000000000000000000000000000080` | Yes |
| `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05` | Yes |
| `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85` | Yes |
| `c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a` | Yes |
| `c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa` | Yes |
| `0100000000000000000000000000000000000000000000000000000000000080` | No |
| `ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` | No |
| `edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` | No |
| `edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` | No |
| `eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` | No |
| `eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` | No |

### Required test vectors

The byte-level vectors will live in `docs/specs/test-vectors/ed25519-verify.json`, in the file format that `docs/specs/test-vectors/README.md` defines. The app and the server MUST pass the same file. Each vector states the expected result of the key check and of the signature check.

| ID | Case | Expected |
| --- | --- | --- |
| ED-01 | Valid signatures, including an empty message and the RFC 8032 section 7.1 vectors | Accept |
| ED-02 | Changed message, changed `R`, changed `S`, and wrong key | Reject |
| ED-03 | `S = L`, a valid `S` plus `L`, a valid `S` plus `8L`, and a valid `S` with bit 255 set | Reject |
| ED-04 | `A` is each of the eight small-order points, with a signature that satisfies S6 | Reject |
| ED-05 | `A` is each of the six non-canonical small-order encodings, with a signature that satisfies the equation | Reject |
| ED-06 | `R` is the identity, with `S = k * a`, which satisfies S6 | Reject |
| ED-07 | `R` is each of the other seven small-order points, valid only under the cofactored equation | Reject |
| ED-08 | `R` is each of the six non-canonical small-order encodings | Reject |
| ED-09 | Mixed-order `A` with a signature that satisfies S6 | Reject |
| ED-10 | Mixed-order `A` where only the unreduced `k` satisfies the equation | Reject |
| ED-11 | Mixed-order `A` and mixed-order `R` whose torsion parts cancel, so S6 holds | Reject |
| ED-12 | Mixed-order `R` with a prime-order `A`, valid only under the cofactored equation | Reject |
| ED-13 | `A` not on the curve, and `R` not on the curve | Reject |
| ED-14 | Key check only: `y + p` for every `y` from 2 to 18 that is on the curve. Nobody knows a private key for these points, so no signature vector can exist. | Reject |
| ED-15 | Signatures of 0, 63, and 65 bytes, and keys of 0, 31, and 33 bytes | Reject, without an exception to the caller |

ED-04, ED-06, ED-09, and ED-11 are the cases where real runtimes disagree today. A test run that skips them proves little.

## HTTP API

### Transport

- The client MUST use HTTPS and MUST verify the certificate. It MAY use plain HTTP only for a loopback address.
- Request and response bodies are JSON in UTF-8, with the content type `application/json`. Errors use [`application/problem+json`](https://www.rfc-editor.org/rfc/rfc9457).
- Binary values are `base64url` strings of the exact canonical bytes. A receiver MUST reject padding, whitespace, and non-canonical trailing bits.
- A receiver MUST reject a missing field, a duplicate key, and a wrong type. The server MUST reject unknown request fields. The client MUST ignore unknown response fields and MUST NOT base a security decision on them.
- Every response MUST carry `Cache-Control: no-store`. A cached head looks like a rollback.
- The client MUST NOT follow a redirect to another origin.

### Versioning

`GET /.well-known/seirei-sync` needs no authentication and returns:

```json
{
	"protocol_versions": [1],
	"limits": {
		"max_payload_bytes": 262144,
		"max_operations_per_append": 16,
		"max_append_payload_bytes": 524288,
		"max_page_payload_bytes": 1048576
	}
}
```

- All other paths start with `/v1`. A breaking change gets a new number in the path and in every signed header.
- The client MUST store the highest protocol version that it has used for each vault. It MUST NOT use a lower one, so a server cannot force a downgrade.
- An unknown version in the path returns `404` with the code `unsupported_version`.

### Limits

| Limit | Value | Reason |
| --- | --- | --- |
| Payload of one operation | 256 KiB | Fits the [2 MB row limit of D1](https://developers.cloudflare.com/d1/platform/limits/) |
| Operations in one append | 16 | Bounds signature checks for the [10 ms CPU limit](https://developers.cloudflare.com/workers/platform/limits/#cpu-time) of Workers Free |
| Total payload in one append | 512 KiB | Bounds JSON, base64url, and hash work for the same limit |
| Total payload in one page | 1 MiB | Stays under the [4.5 MB response limit](https://vercel.com/docs/functions/limitations) of Vercel Functions |
| Append request body | 1 MiB | Applies before JSON parsing |
| Any other request body | 64 KiB | Applies before JSON parsing |

These values are part of version 1. A server MUST accept requests up to them and MUST reject larger ones. If an item version does not fit, the client MUST tell the user that this item cannot sync. It MUST NOT drop the item without a notice.

### Create a vault

`POST /v1/vaults` stores a `genesis` operation. The request has the header `Authorization: Bearer <admission token>` and this body:

```json
{ "operation": { "header": "...", "signature": "...", "payload": "..." } }
```

The server checks the admission token, then [log validity](#log-validity) for a log with one operation. It returns `201` with the head. If the vault ID exists with the same `operation_hash`, it returns `200`. If the vault ID exists with another one, it returns `409` with the code `vault_exists`.

The admission token decides who may store data on this server. The operator generates at least 128 random bits. A person MUST NOT choose the token. The token gives no access to an existing vault. A server MUST NOT accept vaults without a token unless its operator turned that on explicitly.

### Fetch operations

`GET /v1/vaults/{vault_id}/operations?after={seq}&limit={count}` returns the operations with a `seq` greater than `after`, in order. It requires a session of a member. `after` is 0 for the whole log. `limit` is 1 to 256, with a default of 256.

```json
{
	"head": { "seq": 42, "hash": "..." },
	"operations": [{ "header": "...", "signature": "...", "payload": "..." }],
	"has_more": false,
	"head_statements": [{ "statement": "...", "signature": "..." }]
}
```

- `head`, `operations`, and `head_statements` MUST come from one consistent snapshot of the storage.
- The server MAY return fewer operations than `limit`. It MUST return at least one if `after` is lower than `head.seq`.
- `has_more` is `true` exactly when the last returned operation has a lower `seq` than `head.seq`. The client then fetches the next page, with `after` set to the last `seq` that it verified. The head can advance between pages.
- If `after` is higher than `head.seq`, the server MUST return `200`, its real head, and no operations. The client then detects the rollback.

### Append operations

`POST /v1/vaults/{vault_id}/operations` appends a batch only if the head is still the expected one. It requires a session of a member.

```json
{
	"expected_head": { "seq": 42, "hash": "..." },
	"operations": [{ "header": "...", "signature": "...", "payload": "..." }]
}
```

The server does the following, in order:

1. Check the size limits, the session, and that every binary value is canonical.
2. Check that the first operation has `seq = expected_head.seq + 1` and `prev_hash = expected_head.hash`, and that the batch is chained.
3. If the current head is not `expected_head`, compare the batch with the stored operations at the same `seq` values. If every `operation_hash` is equal, return `200`. Otherwise return `409` with the code `head_mismatch` and the current head.
4. Check [log validity](#log-validity) for each operation against the membership and epoch at `expected_head`, updated by the earlier operations in the batch.
5. Commit the operations, the new head, and the changes to membership in one atomic compare-and-swap on `expected_head`. If the swap fails, continue at step 3.
6. Return `201` with the new head, and only after the commit is durable.

A batch is all or nothing. The author of an operation does not have to be the device that owns the session, because a member may restore operations that a server lost. The author must still be a member at that point in the log.

Step 4 uses the membership at `expected_head`, and step 5 proves that `expected_head` is still current. A revocation that commits in between therefore makes the swap fail.

### Idempotency and retries

No separate idempotency key is needed, because `operation_hash` identifies the exact bytes.

- The client MUST store a signed batch durably before it sends the batch. After a timeout or a crash, it sends the same bytes again.
- After `head_mismatch`, the client fetches and verifies the new operations. It removes from its outbox every change whose `change_id` is now in the log. It signs the rest again with a new `seq` and `prev_hash`.
- When it signs again, the client MUST keep each `change_id`, timestamp, and parent list. If the epoch changed, it MUST encrypt the change set again under the new vault key.
- The client MUST build the payload of `device_add` and `epoch_change` again from the current log before it signs again. The old key packages can miss an epoch or a member.
- The client MUST wait before each retry, with exponential backoff and random jitter. It MUST respect `Retry-After`.

### Publish a head statement

`PUT /v1/vaults/{vault_id}/heads/{device_id}` stores the latest [head statement](#head-statements) of the session's device. The body is `{ "statement": "...", "signature": "..." }`.

The server MUST check that the device is the session's device, that the signature is valid, and that the log has this hash at this `seq`. It returns `204`. It returns `409` with the code `stale_statement` if the stored statement has a higher `seq`, and `409` with the code `head_mismatch` if the hash does not match its log.

### Errors

Every error body has `type`, `title`, `status`, and `code`. A `head_mismatch` body also has `head`. The client MUST decide by `code`, not by `title`. Error bodies MUST NOT repeat request content.

| Status | `code` | Meaning | Client action |
| --- | --- | --- | --- |
| 400 | `malformed_request` | Bad JSON, field, or encoding | Stop and report a bug |
| 401 | `authentication_failed` | Bad challenge, signature, device, or admission token | Start a new session once, then report |
| 401 | `session_expired` | Session missing, unknown, or expired | Start a new session |
| 403 | `device_revoked` | The server says that this device was revoked | See [the revoked device](#the-revoked-device) |
| 404 | `vault_not_found` | Unknown vault, or the device was never a member | Report |
| 404 | `enrollment_not_found` | Unknown, used, or expired enrollment | Start enrollment again |
| 404 | `unsupported_version` | Unknown protocol version | Report |
| 409 | `head_mismatch` | The head moved | Fetch, merge, sign again |
| 409 | `vault_exists` | The vault ID is taken | Report |
| 409 | `stale_statement` | A newer head statement exists | Fetch, then publish again |
| 413 | `too_large` | A limit was exceeded | Split the batch, or report the item |
| 422 | `invalid_operation` | The operation breaks a log rule | Stop and report a bug |
| 429 | `rate_limited` | Too many requests | Wait for `Retry-After` |
| 500 | `internal_error` | Server fault | Retry the same bytes |
| 503 | `unavailable` | Storage unavailable | Retry the same bytes |

Unknown vaults and vaults of other people MUST return the same `404`, so a device cannot probe for vault IDs. An error never changes the client's verified state.

## Authentication

A device proves that it holds its signing key by answering a challenge. There is no login password.

### Session protocol

1. The client sends `POST /v1/auth/challenges` with `{ "device_id": "..." }`. The server binds the challenge to that ID.
2. The server returns `{ "challenge": "...", "expires_at": 1798675200 }`. The challenge has 32 random bytes and lives for at most 60 seconds.
3. The client signs `enc("session", protocol_version, server_origin, device_id, challenge)`. `server_origin` is the scheme, host, and port that the user configured, never a value from the server.
4. The client sends `POST /v1/auth/sessions` with `signing_public_key`, `challenge`, and `signature`.
5. The server consumes the challenge atomically, so that it works once. It computes `device_id` from the key and compares it with the ID in the challenge. It then checks the signature, with its own configured origin, by the [Ed25519 verification rule](#ed25519-verification-rule).
6. The server returns `{ "session_token": "...", "expires_at": 1798676100 }`. The token has 32 random bytes and lives for at most 15 minutes.

The client sends the token as `Authorization: Bearer <token>`. `DELETE /v1/auth/sessions/current` ends the session.

- A session proves only that the client holds a key. Anyone can create one, and it opens no vault by itself. The server needs no list of devices across vaults, and it MUST limit the rate of these requests.
- The server MUST store only the SHA-256 hash of a token, and MUST NOT log tokens or signatures.
- The server MUST check vault membership at the current head on every request. A revocation therefore takes effect at once, even for an open session.
- Signing `server_origin` stops a hostile server from passing on a challenge from an honest one.
- A stolen token can read ciphertext until it expires. It cannot append, because each operation needs a member's signature.

### Why a device key and not OPAQUE

| Question | Device-key challenge | [OPAQUE](https://www.rfc-editor.org/rfc/rfc9807) |
| --- | --- | --- |
| What does the server hold? | A public key | A record that permits offline password guesses after a server compromise, unless the Secret Key is mixed in |
| Does it need new cryptography? | No. Operations already need Ed25519. | Yes: an oblivious PRF and a key exchange, on both sides |
| Can one device be revoked? | Yes, by the log | Not by itself, because every device knows the same password |
| Can a person log in with no enrolled device? | No | Yes |

The first three rows favor the device key. The master password never takes part in a request, so the server cannot receive a password or a password equivalent.

The last row is the cost. A person who loses every device cannot fetch the vault, even with the master password and the Secret Key. Recovery is open as S3, and OPAQUE could return as one answer to it. See [SY-2](#open-questions).

## Rollback and fork detection

### What the client stores

For each vault, the client MUST store the following in the same atomic write as the items that depend on it:

| State | Use |
| --- | --- |
| Server origin and highest protocol version | Prevents a downgrade or a change of server |
| `vault_id` and the `operation_hash` of `genesis` | Pins the identity of the log |
| Verified head | Detects a rollback |
| `operation_hash` for every verified `seq` | Compares with statements about older heads |
| Members, revoked device IDs, and epoch | Checks later operations |
| Newest valid head statement of each other device | Shows when the device was last seen |
| Statements above the verified head | Detects a fork or withheld operations |
| Outbox of signed batches and unsent changes | Makes retries safe |
| Clock state for [timestamps](#timestamps) | Keeps timestamps increasing |
| Sync status | Survives a restart |

The client MUST NOT advance the verified head before the operations up to it are verified and merged in that write.

### Head statements

A head statement is a signed checkpoint. It says which history a device has verified.

| Field | Type | Rule |
| --- | --- | --- |
| `protocol_version` | unsigned 16-bit | MUST be 1. |
| `vault_id` | 16 bytes | MUST match the log. |
| `device_id` | 32 bytes | The signer. MUST be a member. |
| `seq` | unsigned 64-bit | The verified head |
| `head_hash` | 32 bytes | `operation_hash` at `seq` |
| `issued_at` | unsigned 64-bit | Milliseconds since the Unix epoch by the signer's clock, rounded down to a full hour. Shown to the user, never used in a check. |

The signature covers `enc("head-statement", statement)`.

- A client MUST fetch and verify before it signs a statement. This also covers a device that was restored from a backup.
- A client MUST publish a statement after its verified head advances. It SHOULD publish one every 24 hours while it is online, so that a silent device is visible.
- Each operation also commits to a head through `prev_hash`, so a device that writes confirms history as well.

### Checks on every response

The client MUST run one sync exchange at a time for each vault. It MUST discard a reply to a request that it gave up on, because an old reply looks like a rollback.

Let `(n, h)` be the verified head when the client sent the request. The client runs these checks before it applies anything. Checks that say "last page" run only when `has_more` is `false`:

| Observation | Conclusion |
| --- | --- |
| `head.seq < n` | Rollback |
| `head.seq = n` and `head.hash != h` | Fork |
| The operation at `n + 1` has a `prev_hash` other than `h` | Fork |
| An operation breaks [log validity](#log-validity) | Invalid log |
| `has_more` contradicts the operations, or, on the last page, the verified operations do not end at the claimed `head` | Bad response |
| A valid statement from a member has a `seq` up to the new verified head and a different hash there | Fork |
| On the last page, a valid statement has a `seq` above the server's head, and a second fetch does not return the missing operations | Withheld operations |
| A statement from a device goes back to a lower `seq` than one already seen | Withheld statements |

A bad response contains no conflicting signature. The client discards it and tries again with backoff.

A statement above the verified head cannot be checked yet. The client MUST keep it until its log reaches that `seq`, and then compare the hashes. It MUST keep at least 64 such statements for each device. When the space is full, it MUST drop new ones and keep the oldest. A server could otherwise replace the evidence of a fork with a newer statement each time.

The client MUST keep the evidence: the conflicting operations, statements, and heads.

### What the client does

| Status | Cause | Behavior |
| --- | --- | --- |
| Current | All checks pass | Normal sync |
| Incomplete | Withheld operations or statements, repeated bad responses, or a missing vault key | Keep syncing. Show a warning that names the device whose changes are missing. |
| Frozen | Rollback, fork, or invalid log | Stop applying and appending for this vault. Show an error that stays visible. Fetch only to test the ways to continue below. |

In the frozen state, the client MUST keep the last good state and MUST let the user read and edit locally. New edits go to the outbox. The client MUST NOT leave this state by itself, and the state MUST survive a restart.

The message MUST say what happened in plain words, for example: "The sync server showed an older version of this vault. Your data on this device is safe. Sync has stopped." It MUST NOT blame the server for certain, because a restored server backup or a faulty device can cause the same evidence.

The user has three ways to continue:

- **Restore the server's log.** This is allowed only when the server's head is an ancestor of the verified head. After the user approves, the client appends the missing operations again, byte for byte. This repairs a server that was restored from a backup. A device that joined after the backup is not in the restored log, so an older member has to do it.
- **Resume.** This is allowed only when a new fetch returns a log that extends the verified head and passes every check, including the checks against all stored statements and evidence. Other devices use it after one device restored the server's log.
- **Start a new log.** The user picks one device. That device creates a new vault ID and a new `genesis`, then enrolls the other devices again. The app MUST NOT merge the branches of a fork without the user's decision.

A new log carries the complete version history. The first device appends every version that it knows, parents first, with the original `change_id`, `timestamp`, and `parents`. It MAY set the body of a replaced version to `omitted`. Another device then appends, in the same way, only the versions whose `change_id` is missing from the new log. Because replaced versions keep their IDs, an old version cannot come back as a conflict.

### What clients cannot detect

A server that shows two devices different histories, and never lets one see the other's operations or statements, cannot be caught through the server alone. This limit is called [fork consistency](https://www.usenix.org/legacy/event/osdi04/tech/full_papers/li_j/li_j.pdf), and it applies to every untrusted store. Withholding also looks the same as a device that is switched off.

The client therefore MUST provide two aids:

- **Last seen.** A list of devices with the `seq` and `issued_at` of the newest statement from each one.
- **Direct comparison.** A screen that shows the device's signed head statement as a QR code, for the other device to scan. This compares the full hash, so the app SHOULD offer it first. For a device without a camera, the screen shows a 40-digit code: `SHA-256(enc("head-code", vault_id, seq, head_hash))`, read as a big-endian integer, modulo 10^40. It is longer than the enrollment codes because a hostile member could prepare both branches and search for two that share a code. If the devices are at different `seq` values, the one that is ahead shows the code for the lower `seq`.

A device with no stored state has nothing to compare against. Enrollment gives it a verified starting point. A device restored from an old backup accepts any valid extension of that backup, so it can miss a rollback to a later point.

## Device enrollment

An enrolled device, the **approver**, admits a **new device**. The server never vouches for a key. The QR code contains only public data, so a photograph of it gives no access.

1. The new device generates a signing key pair, a key-agreement key pair, and a 32-byte random nonce. The private keys never leave it.
2. The new device shows a QR code of `enc("enrollment", protocol_version, signing_public_key, agreement_public_key, nonce)`. `enrollment_id` is the SHA-256 hash of those bytes. The app MUST also offer the same content as text, for a device without a camera. The new device then also shows a 20-digit request code.
3. The person scans the code with the approver, which MUST be unlocked and have the status Current. The approver runs the [key check](#key-check) on the signing key. If the content arrived as text, the person MUST type the request code from the new device's screen into the approver, and the approver MUST stop if it does not match the text.
4. The approver asks the person to confirm, in words that say the new device will be able to read the whole vault. The app MUST NOT start this step from a link, a notification, or a server message.
5. The approver appends a `device_add` operation. Its key packages let the new device read every epoch in the log.
6. After the commit, the approver sends an enrollment reply to `PUT /v1/vaults/{vault_id}/enrollments/{enrollment_id}`. The reply is encrypted to the new device's key-agreement key. It holds the server origin, `vault_id`, the hash of `genesis`, and the head at the `device_add` operation.
7. The new device fetches the reply from `GET /v1/enrollments/{enrollment_id}`, from the server origin that the person typed. This request needs no session.
8. The approver shows a 20-digit code. The person **types it into the new device**. Both sides compute it as the first 16 bytes of `SHA-256(enc("enrollment-code", QR content, reply content))`, read as a big-endian integer, modulo 10^20.
9. If the code matches, the new device starts a session and fetches the log from `seq` 1. It verifies that the log contains the `genesis` and the head from the reply, and that the operation at that head is its own `device_add`. It then opens every key package and publishes a head statement. If one does not open, enrollment fails.

The code in step 8 proves to the new device that it joined the right vault. Without it, a hostile server could offer a vault of its own and collect whatever the person saves there. The person types the code because a "do they match?" button is easy to press without looking.

- The request code is computed like the code in step 8, from `enc("enrollment-request-code", QR content)`. It protects the text on its way to the approver. Without it, someone who changes the text gets the vault keys in step 5, before the check in step 8.
- The new device MUST NOT show the code that it expects in step 8, MUST NOT store user data in the vault before the code matches, and MUST erase its new keys after three wrong attempts or 10 minutes.
- If enrollment fails after step 5, the approver MUST offer to revoke the new device.
- The server MUST accept one reply for each `enrollment_id`, limit it to 16 KiB, delete it after 10 minutes, and return the same `404` for unknown and expired IDs.

A person can still be tricked into scanning an attacker's code. The confirmation in step 4 is the only defense, so its text needs a usability test. How the new device unlocks its local vault belongs to `docs/specs/vault-format.md` and to S3.

## Device revocation and key rotation

Revocation is one `epoch_change` operation. It removes the devices and replaces the vault key together, so no log state exists in which a revoked device can read new data.

1. The revoking device fetches, verifies, and merges the current log.
2. It generates a new random vault key. It MUST NOT derive this key from an earlier key or from the account key.
3. It appends `epoch_change` with the revoked device IDs and one key package for each remaining member.
4. If the append fails with `head_mismatch`, it starts again at step 1. If the member list changed, it MUST stop and ask the user again. It MUST NOT send the new key to a device that the user has not seen in this step.

Before step 3, the client MUST list every member that a revoked device added, directly or through other devices, and MUST select those members for revocation by default. A stolen device could otherwise add a second one and keep its access.

After the operation:

- Every later operation by a revoked device is invalid. Clients and servers MUST reject it.
- Every `data` operation MUST use the new epoch. A client with unsent changes encrypts them again before it sends them.
- New item versions MUST use item keys that the revoked device never held.
- The client MUST tell the user to change the passwords that the lost device could read. Rotation protects only later data. It cannot take back what a device already has. The warning MUST include every change that a client sent before it learned of the revocation, because the server may have kept a rejected request that uses the old key.
- The client SHOULD show the revocation on every other device, with the name of the device that did it.

A client MAY append `epoch_change` with no revoked devices to rotate the key alone. A device MUST NOT revoke itself, because it would know the new key. Another device has to remove it.

A server that cooperates with a revoked device can hide the revocation from devices that have not seen it. Those devices are then on a fork, and the [limits above](#what-clients-cannot-detect) apply. The client SHOULD show which devices have confirmed the revocation through a head statement.

### The revoked device

`device_revoked` is a claim by an untrusted server. The app MUST NOT delete the vault, the keys, or unsent changes because of it. It stops syncing, tells the user, and offers to export the unsent changes.

## Conflict resolution

### Change sets

The payload of a `data` operation is one encrypted change set. It holds one or more item versions that apply together. All of these fields are encrypted:

| Field | Type | Meaning |
| --- | --- | --- |
| `change_id` | 16 random bytes | Identifies this version forever |
| `item_id` | 16 random bytes | The item |
| `timestamp` | wall time and counter | See [Timestamps](#timestamps) |
| `parents` | sorted list of `change_id` | The versions that this one replaces |
| `body` | item content, `deleted`, or `omitted` | The complete new state of the item. `omitted` is allowed only for a replaced version that a client copies into a [new log](#what-the-client-does). |

The author is the `device_id` in the operation header. An ordinary edit has one parent, the version that the user edited. A new item has none.

### Timestamps

Timestamps are [hybrid logical clocks](https://cse.buffalo.edu/tech-reports/2014-04.pdf): `wall`, an unsigned 48-bit number of milliseconds since the Unix epoch, and `counter`, an unsigned 16-bit number. They compare by `wall` first and then by `counter`.

- **On a local edit**, `wall' = max(wall, device clock)`. `counter'` is `counter + 1` if `wall'` equals `wall`, and 0 otherwise. If the counter would overflow, add 1 to `wall'` and set the counter to 0. At the maximum value, both fields stay at the maximum.
- **On a merged version**, set the local clock to the greater of the local clock and the version's timestamp.

A timestamp only breaks ties between versions that did not know about each other. It never decides whether one version replaces another. `parents` decides that. A wrong clock can therefore change which conflicting version is shown first, but it cannot erase an edit.

A client MUST NOT reject or reorder a version because of its timestamp. Devices have different clocks, so such a rule would make them disagree. A client SHOULD warn the user about a timestamp more than 24 hours ahead of its own clock.

### Merge rules

For each item, the client keeps the set of **current versions**: those that no later version replaced. The client processes versions in log order:

- **M1.** Skip a version if its `change_id` was already processed.
- **M2.** Remove from the item's current versions every parent that was processed earlier for the same `item_id`. Ignore every other parent. Then add the version. A missing parent MUST NOT cause a version to be skipped.
- **M3.** If at least one current version has content, the item exists. The displayed version is the greatest of those by `(timestamp, device_id, change_id)`, where the IDs compare as unsigned bytes.
- **M4.** If every current version is `deleted`, the item is deleted.
- **M5.** If an item has more than one current version, it is in conflict. The client MUST keep all of them, MUST tell the user, and MUST let the user see each one.
- **M6.** A conflict ends only when a user's action creates a version whose parents include the versions that the user resolved. A client MUST NOT append a resolution by itself. Two devices that did so at once would create a new conflict.

The rules have these results:

| Case | Result |
| --- | --- |
| Two devices edit an item offline | Both versions stay. The same one is displayed on every device. |
| One device deletes, another edits offline | The edit wins, and the item stays. The user sees that another device deleted it. |
| A device deletes an item after it saw the latest edit | The item is deleted. |
| Two devices delete the same item | The item is deleted, with no conflict to show. |
| A user edits an item that is in conflict | Only the edited version is replaced. The other versions stay until the user resolves them. |

M5 does not apply when all current versions are `deleted`. A current version that is `omitted` has no content to show, so the client MUST report it as missing data and MUST NOT treat it as a deletion.

These rules guarantee that no edit disappears without a notice. They do not decide what the conflict screen looks like, or whether it helps to merge single fields. Those choices are open as V3, and each one can be built on these rules. Resolving a conflict is an ordinary edit with more than one parent.

A client MAY delete the content of replaced versions. It MUST keep their `change_id` and `parents`.

Two more rules keep all devices equal:

- The client MUST merge its own operations from the verified log, by the same steps as operations from other devices. Its unsent changes are applied on top.
- `parents` MUST name only versions that are in the verified log or earlier in the outbox. If a version cannot be sent, for example because it is too large, the client removes it from the outbox when the user edits the item again. The new version then takes over the parents of the removed one.

### Payloads that do not decrypt

A member with a bug can append an operation with a valid signature whose payload does not decrypt or decode. Every device sees the same bytes, so every device gets the same result:

- The client MUST skip the whole change set, continue with the next operation, and tell the user which device wrote it.
- The client MUST NOT enter the frozen state, because one faulty device would then stop sync for all of them.
- If the client has no usable vault key for the epoch, it MUST NOT skip the change set. It keeps the encrypted payload, continues to verify the log, and enters the status Incomplete. It MUST NOT append.

A missing key means that another member wrote a bad key package. Log validity cannot detect this, because only the recipient can open the package. To repair it, another member revokes the affected device and enrolls it again with new keys. A `device_add` has a package for every epoch, so the device can then read the payloads that it kept. Its unsent changes stay in its outbox.

## Metadata

The server and its hosting provider can see everything in this table.

| Visible data | Why it is needed | How it is reduced |
| --- | --- | --- |
| Vault ID, device IDs, enrollment IDs | Routing and access | Random values or hashes of random keys. No name, email address, or device name. |
| Device public keys, and which device added or revoked which | Access control | None. The server enforces the device list. |
| Which vaults share a device | A device uses one signing key | None. IP addresses show the same link. |
| Author of each operation | Checks membership | None |
| `issued_at` in head statements | Shows when a device was last seen | Rounded down to a full hour |
| Kind, `seq`, and epoch of each operation | Ordering and access | `data` hides whether it is an edit, a deletion, or a conflict resolution, and how many items it holds. |
| Payload size | Storage | [Padding](#padding) to five sizes |
| Time of each request and operation | Cannot be avoided | A random delay before upload |
| IP address, TLS details, and `User-Agent` | Transport | The `User-Agent` MUST be the constant `seirei-pass-sync/1`, without an app version or operating system. |
| How often and how far each device has synced | Fetches and head statements | None |
| Total number of operations and bytes | Storage | None |

The server cannot see item IDs, titles, URLs, item counts, item timestamps, device names, or which operations touch the same item.

- The client MUST NOT put item data in a URL, a header, or an error report.
- The client SHOULD combine edits that happen close together. It SHOULD wait a random time of up to 30 seconds before it uploads, unless the user asks for an immediate sync.
- The server MUST NOT log request bodies, response bodies, or `Authorization` headers. It SHOULD delete IP addresses from its logs within 7 days.

Users who want to hide their IP address need a VPN or a similar tool. This protocol does not hide it.

### Padding

Before encryption, the client MUST pad a change set so that the payload is exactly 1, 4, 16, 64, or 256 KiB long. It uses the smallest size that fits. The padding is inside the authenticated ciphertext, and a client MUST reject a change set with malformed padding.

This hides the length of a password or a note up to the bucket. It costs up to four times the storage for large changes, and more for changes far below 1 KiB. The server cannot check padding, so client tests must.

## Storage adapter contract

The server has one core and one adapter for each storage provider. The core owns all protocol rules. An adapter only stores and returns bytes.

```ts
type Head = { seq: number; hash: Uint8Array };

interface VaultStore {
	createVault(vaultId: Uint8Array, genesis: StoredOperation, members: Member[]): Promise<"created" | "exists">;
	readSnapshot(vaultId: Uint8Array, afterSeq: number, limits: PageLimits): Promise<Snapshot | null>;
	append(vaultId: Uint8Array, expected: Head, operations: StoredOperation[], change: MembershipChange): Promise<"committed" | "head_mismatch">;
	putHeadStatement(vaultId: Uint8Array, deviceId: Uint8Array, seq: number, statement: Uint8Array): Promise<"stored" | "stale">;
}

interface EphemeralStore {
	put(key: Uint8Array, value: Uint8Array, expiresAt: number): Promise<"stored" | "exists">;
	take(key: Uint8Array): Promise<Uint8Array | null>;
	get(key: Uint8Array): Promise<Uint8Array | null>;
}
```

### Requirements

- **ST-1. Atomic compare-and-swap.** `append` commits all operations, the new head, and the membership change if and only if the current head equals `expected` in both `seq` and `hash`. Of several concurrent calls with the same `expected`, at most one commits.
- **ST-2. All or nothing.** After a crash, a timeout, or `head_mismatch`, storage holds either the complete batch or none of it.
- **ST-3. Durable before success.** `append` returns `"committed"` only when the data survives a process crash, and a power loss if the provider can promise that.
- **ST-4. Linearizable reads.** A read that starts after a commit returns that commit or a later one. The adapter MUST NOT read from a replica or a cache that can lag. A stale read looks like a rollback and freezes the client.
- **ST-5. Consistent snapshot.** `readSnapshot` returns the head, members, operations, and head statements of one point in time.
- **ST-6. Immutable history.** No method changes or deletes a stored operation. The pair `(vault_id, seq)` is unique.
- **ST-7. Exact bytes.** Data comes back byte for byte. Hashes compare as bytes, not as text with a collation.
- **ST-8. Single use.** `take` returns a value to at most one caller. This makes a challenge work once. Expired values are never returned.
- **ST-9. Unknown results.** If the adapter cannot tell whether a commit happened, it throws. The core returns `503`, and the client sends the same bytes again.
- **ST-10. Isolation.** No method can return or change data of another vault.

An operator who restores a backup breaks ST-6 from the client's point of view. Clients will report a rollback. The server documentation MUST say so and MUST point to [the repair](#what-the-client-does).

### Provider notes

| Provider | Compare-and-swap | Durability and reads |
| --- | --- | --- |
| Cloudflare Durable Objects | One SQLite-backed object for each vault. Compare and write inside one [`transactionSync()`](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/#transactionsync), with no `await` between them. | [Output gates](https://developers.cloudflare.com/durable-objects/best-practices/rules-of-durable-objects/) hold the response until the write completes. Do not use `allowUnconfirmed`. |
| Cloudflare D1 | One [`batch()`](https://developers.cloudflare.com/d1/worker-api/d1-database/#batch) in which **every** statement repeats the head condition. See the warning below. | Read from the primary. [Read replicas](https://developers.cloudflare.com/d1/best-practices/read-replication/) can be arbitrarily out of date. |
| Postgres, on Vercel or Docker | One transaction: `UPDATE` the head `WHERE` `seq` and `hash` match, require one changed row, then insert. This works at [Read Committed](https://www.postgresql.org/docs/current/transaction-iso.html#XACT-READ-COMMITTED), because Postgres checks the condition again after a lock wait. | Keep [`synchronous_commit`](https://www.postgresql.org/docs/current/runtime-config-wal.html#GUC-SYNCHRONOUS-COMMIT) at `on` or stronger. Failover to an asynchronous replica can lose commits. Read from the primary, in one Repeatable Read transaction. |
| SQLite, on Docker | One `BEGIN IMMEDIATE` transaction with the same steps | In WAL mode, set [`synchronous=FULL`](https://www.sqlite.org/pragma.html#pragma_synchronous). `NORMAL` can lose a committed transaction after a power loss. Do not use a network file system. |

**Warning for D1.** An `UPDATE` that matches no row [does not roll back the batch](https://developers.cloudflare.com/d1/worker-api/d1-database/#batch). Suppose a batch inserts operations without a condition and then updates the head with one. If the head hash is wrong, the insert commits and the head does not move. That `seq` is then taken forever, and the vault can never accept another append. Each insert MUST select from the vault row with the same `seq` and `hash` condition, and the adapter MUST check the number of changed rows.

### Platform limits

These values were read on 2026-12-30. The conformance suite and the adapter documentation must track changes.

| Platform | Limit | Consequence |
| --- | --- | --- |
| Workers Free | [10 ms CPU per request](https://developers.cloudflare.com/workers/platform/limits/#cpu-time). Waiting for storage does not count. | Sets the append limits. The server MUST use native SHA-256 and Ed25519. |
| Workers | [128 MB memory per isolate](https://developers.cloudflare.com/workers/platform/limits/#memory), shared by concurrent requests | Check sizes before parsing. |
| Workers Free | [50 subrequests per request](https://developers.cloudflare.com/workers/platform/limits/#subrequests) | An append makes a constant number of storage calls. |
| Durable Objects | [8 MB per row, 10 GB per object, 5 GB per Free account](https://developers.cloudflare.com/durable-objects/platform/limits/) | One object can hold a vault. |
| D1 | [2 MB per row, 100 bound parameters per query, 500 MB per Free database, 10 GB per Paid database](https://developers.cloudflare.com/d1/platform/limits/) | Use one statement for each operation. |
| Vercel Functions | [4.5 MB request body by default, and 4.5 MB response body unless streamed](https://vercel.com/docs/functions/limitations) | The page and append limits stay far below this. |

An append of 16 operations of 64 KiB, twice the allowed total, took 1.8 ms of CPU in Node on an Apple M4 Max. That covers JSON, base64url, SHA-256, and Ed25519, and it excludes storage. Cloudflare's hardware is different, so this result does not prove that the limits fit. Someone MUST measure the largest append on a deployed Workers Free project before version 1 is final.

The key check needs curve arithmetic that WebCrypto does not offer. One check took 1.2 to 1.5 ms in a new Node process on the same computer. It runs for `genesis`, `device_add`, and a new session. A server MAY remember that a `device_id` passed. A batch MUST NOT contain more than one `device_add`.

## Conformance suite

The suite has two halves, because the app and the server share no code. Both run in GitHub Actions on every pull request that changes the protocol, the server, or the client's sync code, and they block the merge.

### Server suite

A black-box HTTP client takes a base URL and an admission token. It runs against every adapter: `workerd` with Durable Objects, `workerd` with D1, Node with Postgres, and Node with SQLite.

| Group | What it checks |
| --- | --- |
| Vectors | Every file in `docs/specs/test-vectors/` that applies to the server, including all of ED-01 to ED-15 |
| Shapes | Every endpoint, status, and `code`. Missing, duplicate, and unknown fields. Non-canonical `base64url` and headers. |
| Limits | Each limit at its value, one below, and one above |
| Compare-and-swap | 50 concurrent appends with one expected head give exactly one `201`. A right `seq` with a wrong `hash` changes nothing, and a later valid append still works. |
| Idempotency | The same batch sent again gives `200` and one copy, also after the head moved |
| Crashes | The process is killed at each step of an append. Afterward the log holds the complete batch or none of it, and every `201` is still there. |
| Authentication | Expired, reused, and foreign challenges. A wrong origin. An expired token. A token that belongs to a revoked device. |
| Access | A device that is not a member gets the same `404` as for an unknown vault. |
| Revocation race | An `epoch_change` and an append by the revoked device run at once, in both orders. |
| Leaks | Logs contain no token, no body, and no planted marker |

A scheduled job, not a pull request job, runs the limits group against a deployed Workers Free project. Pull requests from forks MUST NOT get its credentials.

### Hostile server suite

A scripted server attacks the real client. Each scenario states the status that the client must reach, and that the vault still opens and accepts edits afterward.

| ID | The server | Expected status |
| --- | --- | --- |
| HS-01 | Returns a shorter log than before | Frozen, rollback |
| HS-02 | Returns a different operation at a known `seq` | Frozen, fork |
| HS-03 | Shows two clients different branches, then delivers one client's statements to the other, always the newest one | Incomplete at first. Frozen, fork, when the log reaches the `seq` of a stored statement. |
| HS-04 | Shows two clients different branches and hides everything | Current on both, with an old "last seen". The direct comparison shows the fork. |
| HS-05 | Hides new operations but delivers a statement about them | Incomplete |
| HS-06 | Reorders, repeats, or drops an operation in the middle | Frozen |
| HS-07 | Changes one bit in a header, a signature, or a payload | Frozen, invalid log |
| HS-08 | Returns operations from another vault, or by a device that is not a member | Frozen, invalid log |
| HS-09 | Returns an operation by a revoked device after its revocation | Frozen, invalid log |
| HS-10 | Says `201` but does not store, or stores but says `500` | No lost and no doubled change |
| HS-11 | Says `409` with an invented head | No change to the verified state |
| HS-12 | Says `device_revoked` to a member | No data is deleted |
| HS-13 | Passes on a challenge from another server | The other server rejects the signature |
| HS-14 | Replaces the reply during enrollment, or an attacker changes the enrollment text | A code does not match, and enrollment stops. With changed text, no `device_add` is sent. |
| HS-15 | Offers only an older protocol version | The client refuses |
| HS-16 | Sends endless bodies, deep JSON, or no answer | A bounded error, and the app stays usable |
| HS-17 | Is restored from a backup | Frozen. One client sends the operations again, and the others resume. |
| HS-18 | Is honest and has a log of several pages, or answers late | Current |

### Keep the tests honest

Each check MUST be seen to fail. The suite therefore includes broken servers and clients, and it passes only if they fail. At least these faults are needed: no compare-and-swap, a swap that compares `seq` only, an unconditional insert in a D1 batch, no K4 in the key check, last-writer-wins merging, and a client that does not store its verified head.

## Invariants for the TLA+ model

The model has at least three devices, one of which can be revoked. It has one hostile server and a network that loses, repeats, and delays messages. A device can crash between any two steps and restarts from its stored state. The model treats signatures and hashes as perfect.

### Safety

| ID | Invariant |
| --- | --- |
| INV-1 | **No accepted rollback.** The verified log of a device only grows. Each earlier value is a prefix of each later value. |
| INV-2 | **Fork detected.** If two devices have verified logs where neither is a prefix of the other, and one receives an operation or statement that commits to the other's branch, it freezes at the latest when its own log reaches that `seq`. |
| INV-3 | **Forks never join.** After the verified logs of two devices diverge, no operation that one of them signs from then on enters the verified log of the other. |
| INV-4 | **Convergence.** Two devices with the same verified log, an empty outbox, and a key for every epoch have the same current versions, displayed versions, members, and epoch. |
| INV-5 | **Order independence.** The merge gives the same result for every order of the versions in which parents come first. |
| INV-6 | **No silent loss.** Every readable version in a verified log is current or was replaced by a later version that names it as a parent. |
| INV-7 | **A deletion never hides an edit.** If a version with content is current, the item is displayed. |
| INV-8 | **Authentic operations.** Every operation in a verified log was signed by a device that was a member at that point. |
| INV-9 | **Revocation is final.** After an `epoch_change` that revokes a device, no operation by that device is in any verified log that contains it. |
| INV-10 | **New data uses the new key.** A `data` operation after an `epoch_change` never uses a vault key that a revoked device has. |
| INV-11 | **No doubled change.** Retries, crashes, and lost replies never process one `change_id` twice. |
| INV-12 | **One winner.** With an honest server, at most one append commits for each head, and the log never forks. |
| INV-13 | **No false alarm.** With an honest server that never loses data, no device freezes. |
| INV-14 | **Outbox safety.** A user's change is in the outbox or in the verified log from the moment it is saved, unless the device is revoked. |

INV-3 depends on the signed `prev_hash`. INV-13 needs a separate run with an honest server.

### Liveness

With an honest server, fair scheduling, and an end to new edits, every member reaches the same verified log and an empty outbox. Nothing can be promised with a hostile server.

### What the model must show and cannot show

- The model MUST include runs in which each invariant is broken on purpose, by removing one rule at a time.
- The model MUST include HS-04 as a reachable state, to document the limit of fork detection.
- The model does not cover the code, cryptography, metadata, or enrollment. The [threat model](../threat-model.md#how-to-check-these-properties) assigns enrollment and key secrecy to a protocol verifier such as ProVerif or Tamarin.

## Open questions

Only Guilherme can close these. The IDs `V`, `S`, and `P` refer to the [project goals](../project-goals.md#open-questions-for-guilherme), and `TM` refers to the [threat model](../threat-model.md#open-questions). This page also proposes answers to TM2, TM3, TM5, TM7, and TM9. They are proposals until Guilherme accepts them.

| ID | Question | What this page does until then |
| --- | --- | --- |
| SY-1 | Does the first version include sync (V1), and will the project run a hosted server (V2)? | The protocol works in every case. A hosted server also needs quotas, abuse handling, and an account system, which are not designed. |
| SY-2 | What happens when a person loses every enrolled device (S3)? | Sync cannot recover the vault. Possible answers are a printed recovery device key, or OPAQUE combined with the Secret Key. |
| SY-3 | What does the user see when two devices edited one item offline (V3)? | Every version is kept, and one is displayed by a fixed rule. The screen and field-level merging are open. |
| SY-4 | Should an edit win over a deletion that happened at the same time? | Yes, because the other choice can lose data. |
| SY-5 | Which cryptographic library does the app use (S2)? | The Ed25519 rule works with both BLOOD options. The wrapper is different for each. |
| SY-6 | May every enrolled device add and revoke devices (P2)? | Yes. A thief with an unlocked device can therefore add devices and revoke the others. Roles would need a new operation field. |
| SY-7 | Is typing a 20-digit code during enrollment acceptable, and how do desktops without a camera enroll (P7)? | The code is required. The QR content is also available as text, with a second code to type. |
| SY-8 | Are the padding sizes and the upload delay worth their cost? | Both apply as written. |
| SY-9 | What should the app do after it detects a rollback or a fork (TM8)? | It freezes sync, keeps local editing, and offers the three ways to continue. |
| SY-10 | Should the Secret Key or the account key change after a device is revoked (TM1)? | This page replaces only the vault key and requires VF-4. `docs/specs/vault-format.md` must say what else changes. |

Version 1 leaves out these features on purpose: log compaction, vault deletion through the API, file attachments, sharing between people, and push notifications. Until compaction exists, deleted and replaced ciphertext stays on the server. The payload hash in the header lets a later version remove old payloads without breaking the chain.

## Evidence

The facts below support the [Ed25519 rule](#ed25519-verification-rule), the D1 warning, and the merge rules. They were collected on 2026-12-30 on macOS with an Apple M4 Max. The scripts were throwaway prototypes and are not in the repository. The first implementation pull request should add them as permanent vectors and tests, with an entry in the [research log](../empirical-research.md).

- **Measured: native verifiers disagree.** An independent RFC 8032 implementation generated 45 vectors that cover ED-03 to ED-13 and most of ED-01, ED-02, and ED-15. They ran in Node 26.8.1 (OpenSSL 3.5.7), Bun 1.4.2, Deno 2.7.14, `workerd` 2026-12-27 with the flag on and off, and BLOOD 0.0.28 `std.crypto`. The [platform table](#how-to-implement-the-rule-on-each-platform) lists the differences.
- **Measured: the rule removes the disagreement.** With the wrapper, all of these runtimes gave the expected result on all 45 vectors.
- **Measured: the D1 warning is real.** In SQLite, an unconditional insert followed by a conditional `UPDATE` left an orphan row, and the next valid append failed. The conditional insert did not. This ran in Node's SQLite, not in D1.
- **Measured: the merge rules hold in simulation.** 4,000 random runs with three devices, wrong clocks, and lost replies found no divergence, lost edit, or false alarm. Versions of the rules without compare-and-swap, with last-writer-wins, and with deletions that win by time all failed. These runs did not cover revocation, crashes, or head statements.
- **Measured: a review broke the first draft, and the corrected rules resist the same attacks.** A second model covers missing parents, parent cycles, logs of several pages, late replies, a fork hidden behind newer statements, and the repair of a restored server. All scenarios pass. Five variants, each with one rule removed, fail. Enrollment, revocation races, and bad key packages were corrected in the text but not modeled again.
- **Sourced: `webcrypto_ed25519_spec_verify`.** The name, date, and effect come from the [Cloudflare documentation](https://developers.cloudflare.com/workers/configuration/compatibility-flags/#ed25519-cryptosubtleverify-returns-false-for-small-order-points-and-wrong-length-signatures) and the [`workerd` source](https://github.com/cloudflare/workerd/blob/main/src/workerd/io/compatibility-date.capnp).
- **Not tested.** `crypto.awslc` in BLOOD, deployed Cloudflare Workers, deployed Vercel Functions, and real D1.
