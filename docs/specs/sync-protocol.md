# Sync protocol

This page is the normative specification of the Seirei Pass sync protocol, version 1. It defines what the app and the optional sync server send, accept, and reject.

**The app implements nothing on this page.** A first part of the server exists, and [its README](../../server/README.md) lists what is missing. Decisions that belong to Guilherme are listed in [Open questions](#open-questions) and are not assumed here.

- [Conventions](#conventions)
- [Roles and trust](#roles-and-trust)
- [Operation log](#operation-log)
- [Ed25519 verification rule](#ed25519-verification-rule)
- [HTTP API](#http-api)
- [Authentication](#authentication)
- [Rollback and fork detection](#rollback-and-fork-detection)
- [Device changes](#device-changes)
- [Device enrollment](#device-enrollment)
- [Device revocation and key rotation](#device-revocation-and-key-rotation)
- [Starting a new log](#starting-a-new-log)
- [Recovery](#recovery)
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
| Device change | A `device_add` operation, or an `epoch_change` operation that revokes at least one device |
| Approval | One entry of the master password to add one device, to revoke a set of devices, or to start a new log. See [Approval](#approval). |
| Archive | A read-only copy of a vault and its old log, on a device that left that log. See [The archive](#the-archive). |
| Emergency Kit | The printable PDF with the Secret Key that the app makes during setup |
| Backup file | An encrypted copy of the vaults that the app writes to a folder that the user chose. It is not a backup of the server or an old copy of the app's own files. |

`SHA-256` and `SHA-512` are the FIPS 180-4 functions. `base64url` is the unpadded URL-safe alphabet of [RFC 4648, section 5](https://www.rfc-editor.org/rfc/rfc4648#section-5).

`enc(...)` is the canonical, deterministic byte encoding of [labelled values](vault-format.md#labelled-values) in the vault format: the label, a zero byte, and then each field in order. Integers are big-endian. Where a table on this page has offsets, it defines the exact bytes. `enc` adds no length before a header, a head statement, a signature, or a comparison request, because their lengths are fixed.

### Requirements on the vault format

This protocol is secure only if `docs/specs/vault-format.md` provides the following:

- **VF-1.** `enc` is injective and deterministic. A decoder rejects every input that is not the exact canonical encoding of the decoded value.
- **VF-2.** `enc` includes a label that is different for each kind of signed or hashed structure. The labels on this page are `operation`, `operation-hash`, `head-statement`, `head-code`, `session`, `device-id`, `enrollment`, `enrollment-request-code`, `enrollment-code`, `comparison-request`, `comparison-reply`, and `comparison-proof`, each prefixed with `seirei-pass/sync/v1/`.
- **VF-3.** A key package wraps an epoch's vault key to one device's key-agreement public key. It is bound to the vault ID, the epoch, and the recipient device ID. [HPKE](https://www.rfc-editor.org/rfc/rfc9180) is a candidate.
- **VF-4.** A device that is not a recipient of the new epoch's key packages cannot derive the new vault key from anything it holds. A shared account key that wraps vault keys does not meet this requirement by itself.
- **VF-5.** The associated data of an encrypted change set covers the vault ID, the epoch, and the author's device ID. It does not cover `seq` or `prev_hash`, because a client signs a change set again when it loses a race.
- **VF-6.** Local storage can commit new log entries, merged items, notices, and the sync state in one atomic write.
- **VF-7.** A backup file opens only with both the Secret Key and the master password. An app detects any change to the file.
- **VF-8.** A backup file holds no device private key, vault key, or sync state. A restore creates new vaults, each with a new `vault_id` and a new vault key. On a device without an account, it also creates new device keys.
- **VF-9.** An app can check the master password on the device at any time, without a server, even while the vault is unlocked.

## Roles and trust

The server is an untrusted store. It keeps encrypted, signed operations in order and returns them. It does not merge, decrypt, or interpret vault data.

- The client MUST NOT send plaintext, a vault key, an account key, an item key, a private key, the master password, the Secret Key, or any value derived from the master password or the Secret Key.
- The client MUST NOT send a [pairing](vault-format.md#type-14-pairing) with the browser extension or anything from one, not even encrypted. A pairing belongs to one device. A newly enrolled or restored device has none, and no operation mentions them.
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

A header is exactly 131 bytes long. It holds these fields in this order, with nothing between them:

| Offset | Length | Header field | Type | Rule |
| ---: | ---: | --- | --- | --- |
| 0 | 2 | `protocol_version` | `u16` | MUST be 1. |
| 2 | 16 | `vault_id` | `id` | 16 random bytes. MUST match the log. |
| 18 | 8 | `seq` | `u64` | MUST be the previous `seq` plus 1. MUST NOT exceed 2^53 - 1, so that JSON numbers are exact. |
| 26 | 32 | `prev_hash` | `bytes[32]` | `operation_hash` of the previous operation. All zero bytes when `seq` is 1. |
| 58 | 1 | `kind` | `u8` | One of the [kinds](#operation-kinds). |
| 59 | 4 | `epoch` | `u32` | The epoch in force after this operation. |
| 63 | 32 | `device_id` | `bytes[32]` | The author. MUST be a member at `seq` minus 1, except in `genesis`. |
| 95 | 4 | `payload_length` | `u32` | Exact length of the payload in bytes. |
| 99 | 32 | `payload_hash` | `bytes[32]` | `SHA-256(payload)`. |

The types are those of the [vault format](vault-format.md#encoding). A decoder of these bytes checks only the total length, that `vault_id` is not all zero, and that `seq` is at most 2^53 - 1. [Log validity](#log-validity) covers every other rule. The vectors in [`operation-header.json`](test-vectors/operation-header.json) fix the bytes.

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
| BLOOD 0.0.30, `std.crypto.ed25519_verify` | Enforces K1 to K4 on every call. Accepts `R = O`. | S5 |
| BLOOD 0.0.30, `crypto.awslc` | Enforces K1 to K4 on every call. Accepts `R = O`. | S5 |

[Evidence](#evidence) says how these results were measured.

Two implementations of the wrapper exist. The server has [`ed25519.ts`](../../server/src/core/ed25519.ts). The app has `ed25519_key_valid` and `ed25519_verify` in the vault core's [`Crypto`](../../vault/crypto.blood) interface. It runs all five steps on every call, and does not cache the key check.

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

The byte-level vectors are in [`ed25519-verify.json`](test-vectors/ed25519-verify.json), in the file format that [its README](test-vectors/README.md) defines. The app and the server MUST pass the same file. Each vector states the expected result of the key check and of the signature check.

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
- `head_statements` MUST hold only the newest stored statement of each member at `head`. A client that reached `head` therefore knows every signer.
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

The last row is the cost. A person who loses every device cannot fetch the vault from the server, even with the master password and the Secret Key. Guilherme decided that recovery does not use the server, so it does not need a login without a device. The person restores a backup file instead. See [Recovery](#recovery).

## Rollback and fork detection

### What the client stores

For each vault, the client MUST store the following in the same atomic write as the items that depend on it:

| State | Use |
| --- | --- |
| Server origin and highest protocol version | Prevents a downgrade or a change of server |
| `vault_id` and the `operation_hash` of `genesis` | Pins the identity of the log |
| Verified head | Detects a rollback |
| `operation_hash` for every verified `seq` | Compares with statements about older heads |
| Members, epoch, and the ID and signing key of each revoked device | Checks later operations, and statements of revoked devices |
| Newest valid head statement of each other device | Shows when the device was last seen |
| This device's own newest head statement | Lets it answer a [signed comparison](#signed-comparison) without the server |
| [Statements above the verified head](#statements-that-the-client-cannot-check-yet) | Detects a fork or withheld operations |
| [Statements of unknown devices](#statements-that-the-client-cannot-check-yet), and whether the client dropped one that no dismissal covers | Detects a fork that a device reports before the log adds it |
| [Matches](#which-matches-count) that count, each with its request and reply | Lets the user compare devices at different times |
| [Dismissals](#end-the-warning-about-an-unknown-device) | Ends the warning about an unknown device, also after a restart |
| Outbox of signed batches and unsent changes | Makes retries safe |
| Clock state for [timestamps](#timestamps) | Keeps timestamps increasing |
| [Notices](#notices) that the user has not dismissed | Shows every device change, also after a crash |
| Sync status | Survives a restart |
| The vault IDs of the logs that this log replaced, oldest first | Lets a device recognize a [new log](#when-another-device-meets-the-new-log) |

The client MUST NOT advance the verified head before the operations up to it are verified and merged in that write.

### Head statements

A head statement is a signed checkpoint. It says which history a device has verified.

A statement is exactly 98 bytes long. It holds these fields in this order, with nothing between them:

| Offset | Length | Field | Type | Rule |
| ---: | ---: | --- | --- | --- |
| 0 | 2 | `protocol_version` | `u16` | MUST be 1. |
| 2 | 16 | `vault_id` | `id` | MUST match the log. |
| 18 | 32 | `device_id` | `bytes[32]` | The signer. MUST be a member at `seq` in its own log. |
| 50 | 8 | `seq` | `u64` | The verified head |
| 58 | 32 | `head_hash` | `bytes[32]` | `operation_hash` at `seq` |
| 90 | 8 | `issued_at` | `time` | Milliseconds since the Unix epoch by the signer's clock, rounded down to a full hour. Shown to the user, never used in a check. |

The signature covers `enc("head-statement", statement)`. A decoder checks the total length, that `vault_id` is not all zero, and that `seq` and `issued_at` are at most 2^53 - 1. The vectors in [`head-statement.json`](test-vectors/head-statement.json) fix the bytes.

- A client MUST fetch and verify before it signs a statement, and MUST store its own newest statement in the same atomic write as the verified head. The first part also covers a device whose own files came from an old copy.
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
| A valid statement from a known device has a `seq` up to the new verified head and a different hash there | Fork |
| On the last page, a valid statement from a known device has a `seq` above the server's head, and a second fetch does not return the missing operations | Withheld operations |
| After the last page, the client still has a statement of an unknown device or the record of a dropped one, and no [dismissal](#end-the-warning-about-an-unknown-device) covers it | Unknown signer |
| A statement from a device goes back to a lower `seq` than one already seen | Withheld statements |

A **known device** is one that the client's own verified log has ever added, also if the log revoked it later. Every other device is an **unknown device**. A revoked device can hold the only proof of a fork, because the server may have hidden the revocation from it. The client MUST therefore check the statements of revoked devices like those of members.

Rollback, Fork, and Invalid log take priority over Bad response. A bad response proves nothing against the log, but its signed parts are still evidence. The client MUST NOT use `head` or `has_more` from it. It MUST apply the operations that pass every check, in order, and MUST process the `head_statements`. A valid operation stays valid whatever the server claims around it. The client then tries again with backoff. Without this rule, a server could show an operation of another branch, and the client would forget it.

The client MUST keep the evidence: the conflicting operations, statements, and heads. It MUST also keep the `seq` and `operation_hash` of every valid operation that it received but did not apply, because the same reply froze it or because it was already frozen. Such an operation conflicts with nothing yet, but it can be the only proof of a later fork. Only a member can sign one, so the server cannot invent them. An operation that directly follows the client's own head and breaks log validity is in no valid log. It proves nothing about another branch, and it MUST NOT block a Resume.

A frozen client MUST process the `head_statements` that it receives by the same rules as any other client.

### Statements that the client cannot check yet

The client MUST keep every valid statement that it cannot compare with its log yet, up to these limits. It ignores a statement for another vault, and a second copy with the same statement and the same signature. A copy with another signature is a different statement, because the first one can be the wrong one. For a known device, the client checks the signature at once. It then also ignores a statement of a known device if it already has one of that device with the same `seq` and hash.

| | Known device, `seq` above the verified head | Unknown device, any `seq` |
| --- | --- | --- |
| Why it cannot check | Its log has no operation at that `seq` yet. | It does not have the signing key. `device_id` is only a hash of the key. |
| Limit | 64 statements for each device in each vault | 1,024 statements in each vault, for all unknown devices together |
| When there is no room | Keep the 63 with the lowest `seq` and the one with the highest `seq`. Drop the others. | Keep the ones that arrived first. Drop the new one, and store that this happened. |
| When it can check | The log reaches the `seq`. Compare the hashes. A different hash is a fork. | The log adds the device. Check the signature, and discard the statement if the signature is wrong. Then treat it like any statement of a known device, in the order of `seq`. |
| Status | Incomplete until the client has compared the kept statement with the highest `seq` | Incomplete until the log adds the device or the user [dismisses the warning](#end-the-warning-about-an-unknown-device). After a drop, only a dismissal ends it. |

A statement and its signature take 162 bytes. The limits are therefore 10,368 bytes for each known device and 165,888 bytes for all unknown devices.

- **The client MUST NOT show Current while it keeps such a statement or after it dropped one of an unknown device.** The only exception is a [dismissal](#end-the-warning-about-an-unknown-device) that covers the statement or the drop. During a fetch, it MAY show progress instead of a warning. If the fetch stops early, it MUST show Incomplete.
- **Why a drop is safe for a known device.** A correct device signs only one history, and each head commits to everything before it. If the hash at the highest `seq` matches, every dropped statement with a lower `seq` matches too. If it does not match, the client detects the fork there. Keeping only new statements would let a server replace the evidence each time, and keeping only old ones would let a dropped statement hide a fork.
- **Why no later statement repairs a drop for an unknown device.** Anyone can invent a `device_id` and a `seq`, so the client cannot tell which statement matters. It MUST NOT let a new statement replace an old one. An honest server cannot fill this space, unless more than 1,024 different statements arrive before the operations that add their signers.
- **Checks before a freeze.** The client MUST NOT freeze because of a statement whose signature it has not checked. When the next operation is a `device_add`, it checks the statements of that device before it applies the operation.
- The client MUST change these statements in the same atomic write as the verified head. They survive a restart, and so does the record of a drop.

### What the client does

| Status | Cause | Behavior |
| --- | --- | --- |
| Current | All checks pass | Normal sync |
| Incomplete | Withheld operations or statements, an unknown signer, repeated bad responses, or a missing vault key | Keep syncing. Show a warning that names the device whose changes are missing. For an unknown signer, say that the server sent a statement by a device that is not in this vault, and offer the [signed comparison](#signed-comparison) and a [new log](#starting-a-new-log). If another cause lasts, offer a new log too. |
| Frozen | Rollback, fork, or invalid log | Stop applying and appending for this vault. Show an error that stays visible. Fetch only to test the ways to continue below, and keep the [evidence](#checks-on-every-response) in each reply. |

In the frozen state, the client MUST keep the last good state and MUST let the user read and edit locally. New edits go to the outbox. The client MUST NOT leave this state by itself, and the state MUST survive a restart.

The message MUST say what happened in plain words, for example: "The sync server showed an older version of this vault. Your data on this device is safe. Sync has stopped." It MUST NOT blame the server for certain, because a restored server backup or a faulty device can cause the same evidence.

The user has three ways to continue:

- **Restore the server's log.** This is allowed only when the server's head is an ancestor of the verified head, and when no evidence and no stored statement of a known device contradicts the client's log. A server that forked the vault could otherwise claim an old head to end the frozen state. After the user approves, the client appends the missing operations again, byte for byte. This repairs a server that was restored from a backup. A device that joined after the backup is not in the restored log, so an older member has to do it.
- **Resume.** This is allowed only when a new fetch returns a log that extends the verified head and passes every check, including the checks against all evidence and all stored statements of known devices. Other devices use it after one device restored the server's log.
- **Start a new log.** This needs no other device, no help from the server, and no proof that the fork is over. [Starting a new log](#starting-a-new-log) defines it. The app MUST NOT merge the branches of a fork without the user's decision.

### What clients cannot detect

A server that shows two devices different histories, and never lets one see the other's operations or statements, cannot be caught through the server alone. This limit is called [fork consistency](https://www.usenix.org/legacy/event/osdi04/tech/full_papers/li_j/li_j.pdf), and it applies to every untrusted store. Withholding also looks the same as a device that is switched off.

A client also cannot verify a statement by a device that joined only on the other branch, because its own log never holds that device's key. It shows Incomplete and cannot prove the fork. A false statement by an invented device looks the same. The warning stays in both cases until the user [compares the device with every other member](#end-the-warning-about-an-unknown-device).

A revoked device whose key is in the wrong hands can sign a false statement. An honest server rejects it, because the hash is not in its log. A hostile server can deliver it, and the client then freezes or stays Incomplete. The same device could do this before its revocation, and a hostile server can freeze a client without any key.

The client therefore MUST provide two aids:

- **Last seen.** A list of devices with the `seq` and `issued_at` of the newest statement from each one.
- **Direct comparison.** A comparison of two devices that the user holds, without the server. The app has two forms of it:
  - **[Signed comparison](#signed-comparison).** One device shows a request, and the other one shows a signed reply. This compares full hashes and proves which device replied, so the app SHOULD offer it first.
  - **40-digit code.** Both devices show `SHA-256(enc("head-code", vault_id, seq, head_hash))`, read as a big-endian integer, modulo 10^40. It is longer than the enrollment codes because a hostile member could prepare both branches and search for two that share a code. If the devices are at different `seq` values, the one that is ahead shows the code for the lower `seq`. A match then proves only that the older parts are equal. The code has no signature, and the server can compute it. It can therefore show a fork, but it MUST NOT end a warning.

In both forms, the app on the device that is ahead MUST say that the other device is behind, and MUST name every device change that the other device has not seen.

A device with no stored state has nothing to compare against. Enrollment gives it a verified starting point. A device whose own files came from an old copy, such as a disk image, accepts any valid extension of that copy, so it can miss a rollback to a later point. A device restored from a backup file starts a new log. [Recovery](#what-a-restored-device-cannot-detect) lists what it cannot detect.

### Signed comparison

The user compares the **asking device** with the **other device**. The user carries each message as a QR code that the receiving device scans, or as text. The app MUST NOT send either message through the sync server. If the user sends the text through another service, that service can read or stop it, but it cannot change what the proof covers.

```text
request = enc("comparison-request", statement_a, signature_a, nonce)
proof   = Ed25519-Sign(signing key of the other device,
                       enc("comparison-proof", request, statement_b, common_hash))
reply   = enc("comparison-reply", statement_b, signature_b, common_hash, proof)
```

`statement_a` and `statement_b` are the [head statements](#head-statements) that each device signed and stored when it verified its current head, with their signatures. A comparison therefore needs no new head statement, and no server. `nonce` is 32 random bytes. `common_hash` is the other device's `operation_hash` at the lower of the two `seq` values.

1. The asking device makes a request with a new nonce. It SHOULD sync first if the server answers. It keeps the request only in memory, with at most one open request for each vault. It accepts one valid reply for each request. It MUST discard the request after that reply, after 10 minutes, when the user cancels, when it freezes, when it stores or drops a new statement of an unknown device, and when the app locks or stops.
2. The user gives the request to the other device, which MUST be unlocked. That device MUST refuse a request for a vault that it does not have. It checks `statement_a` by the same rules as a statement from the server. It MUST reply in every status, also if it is frozen or does not know the asking device. A device on another branch could otherwise not show the fork. There are two exceptions. A device whose own log contains its revocation MUST NOT reply, and MUST tell the user that it was removed from the vault. A device that has this vault only in its [archive](#the-archive) MUST NOT reply either. It MUST tell the user that a new log replaced the vault.
3. The asking device checks that the reply decodes, that it names this vault and a device other than itself, and that both signatures pass for the open request. If its own verified log never added the signer, it has no key to check with. It then treats `statement_b` as one more statement of an unknown device. A reply that fails a check changes nothing else, and it MUST NOT freeze the client.
4. The asking device compares `common_hash` with its own hash at the lower of the `seq` in its request and the `seq` in `statement_b`. It also checks `statement_b` by the same rules as a statement from the server.

| Result | Meaning | What the asking device does |
| --- | --- | --- |
| A hash differs, and the signer is a known device, also a revoked one | Fork | It enters or keeps the status Frozen, and keeps the request and the reply as [evidence](#checks-on-every-response). It MUST NOT offer a dismissal. This evidence always contradicts its log, so only a new log ends the frozen state. |
| Every hash matches, and the other device is not ahead | The whole log of the other device is part of this log. | It stores a match if the signer is a member, see [Which matches count](#which-matches-count). |
| Every hash matches, and the other device is ahead | The logs are equal up to the head in the request. | It keeps `statement_b` as a [statement above its head](#statements-that-the-client-cannot-check-yet). It therefore stays Incomplete until its log reaches that `seq`, and it freezes if the hash there is different. This is not a match. The app MUST say that this device is behind and has to sync before the next comparison. |

The nonce makes the reply fresh. Without it, the other device's reply from before a fork would still match.

### End the warning about an unknown device

Guilherme decided that a person can dismiss this warning, but only after a direct comparison with every current member of the device's own log. The client MUST NOT offer a dismissal unless all of these conditions hold at that moment:

- Every other member in the client's own verified log has a match that counts.
- At least one match counts. If the client is the only member left, there is nobody to compare with, and it cannot dismiss the warning. The user can [start a new log](#starting-a-new-log) instead, on this device and with any number of members.
- The client is not frozen.

#### Which matches count

The user compares one device at a time, in any order. A **match** is a [signed comparison](#signed-comparison) in which every hash matches and the other device is not ahead. If the other device is ahead, it can know a member that this client does not know. The client then has to sync, and the user compares with that device again.

The client MUST store each match, with its request and reply, in one atomic write. Matches survive a lock and a restart, so the user can compare devices that are in different places. A match has no maximum age. It counts only if the client made the request after it stored or dropped the newest statement of an unknown device.

| Event before the dismissal | Effect |
| --- | --- |
| A new statement of an unknown device arrives, and the client stores it or drops it | The client MUST discard the open request and every match in the same atomic write. The user compares every member again. An exact copy of a stored statement is not new. |
| The log adds a member | The new member needs a match too. The other matches still count. |
| The log revokes a member | It needs no match any more, and a match with it no longer counts. The other matches still count. |
| A member is lost or out of reach | The dismissal stays blocked until the user reaches the device or revokes it. |
| The log gets another operation | No effect on the matches |
| A comparison finds a fork, or the client freezes for another reason | The client MUST discard the open request and every match, and stays Frozen. A match with another device never ends the frozen state. |

- The app MUST show which members have a match that counts and which ones are missing.
- For a member that the user has lost, the app MUST offer to [revoke](#device-revocation-and-key-rotation) it. A revocation is a device change with its own approval, and a client with this warning can make one. The app MUST first say that nobody can detect a fork with that device afterward, and that the user should not revoke a device that they still have for this purpose.

#### What a dismissal does

The user dismisses the warning with a separate action. If the log has ever revoked a device, the app MUST first say that a fork that a revoked device started is still possible, and that other devices can be on it. A dismissal is not a [device change](#device-changes), so it needs no approval.

- **It covers every statement of an unknown device that the client has at that moment, and the record of a drop.** Every match that counts is newer than all of them.
- **It is recorded only on this device.** In one atomic write, the client stores the matches, what the dismissal covers, and that the user dismissed it. It MUST NOT send this record to the server. Every other device keeps its own warning.
- **It does not erase evidence.** The client MUST keep every covered statement, and the statement still counts toward the limit. When the log adds the signer, the dismissal of that statement ends. The client then checks the statement as if nobody had dismissed it, and freezes if it proves a fork.
- **It ends no other warning.** The client becomes Current only if it has no other reason to be Incomplete.

A second copy of a covered statement changes nothing. Every other new statement of an unknown device starts the warning again, and the user has to compare every member again. If there is no room for a statement, the client drops it and starts the warning again. That also happens when the server repeats a dropped statement, because the client cannot recognize it.

#### Why this is enough

Suppose that the statement is real, so its signer joined on another branch. Follow the enrollments that led to the signer, and take the first device that this client's log does not contain. The device that enrolled it is in this client's log. A correct device enrolls another one only after its own log contains the `device_add`, so the enrolling device knew this operation before the statement arrived. If it is still a member, it needs a match with a later request. In that comparison, it is ahead or on another branch, and neither gives a match.

This does not depend on the order of the comparisons, or on the time between them. It leaves these limits:

- **A fork with a revoked device.** If the enrolling device is revoked, nobody asks it. The client can then show Current on a fork, as in HS-35. The server can also show that branch to a current member after its match, so the fork can grow to include members. A later comparison with such a member shows it. This is the cost of revoking a lost device.
- **A member in the wrong hands.** Whoever has its signing key can sign a false match.
- **A member whose own files came from an old copy.** It does not know the branch that it was on.

## Device changes

Any member can add or revoke a device, and version 1 has no roles. Each device change needs an approval on the device that makes it. Every other member shows a notice.

### Approval

An approval is the master password, typed into the device that makes the change, to add one device, to revoke a set of devices, or to [start a new log](#starting-a-new-log). An unlocked session is not an approval.

- The client MUST first show the exact change: which device it adds, which devices it revokes, or which logs it replaces, and in which vaults. Then it asks for the master password.
- The client MUST NOT accept an unlocked session, an earlier entry of the password, a biometric check, or an operating system prompt instead.
- The client checks the password on the device, as `docs/specs/vault-format.md` defines. It MUST NOT send the password, a value derived from it, or the result of the check to the server or to another device.
- The client MUST NOT sign a device change or a new `genesis` before the check succeeds. After a wrong password or a cancelled prompt, it signs and sends nothing.
- One approval covers only the change that the client showed. Each vault has its own log, so the change can need one operation in each listed vault. The client MUST show every listed vault in which the operation has not committed.
- The client MUST keep the approval only in memory. It MUST discard the approval when the change commits in every listed vault, the user cancels, the app locks, or the app stops.
- If the user cancels, the client MUST delete every signed operation of the change that it never sent. If it may have sent one, it MUST find out whether the operation committed. If it did, the client MUST tell the user, and MUST offer to revoke an added device.
- After `head_mismatch`, the client MAY sign the same change again under the same approval. An enrollment is the same change if it adds the same new device. A revocation is the same change if it revokes the same devices and leaves the same members. Any other change needs a new approval. If the log now contains the change because another member made it, the client drops its own operation and tells the user.
- The client MAY send stored signed bytes again without a new approval. This applies to a retry and to [restoring the server's log](#what-the-client-does).

An `epoch_change` that revokes no device is not a device change. It needs no approval and causes no notice.

The approval is a rule for the app and not a part of [log validity](#log-validity). The log cannot prove that someone typed a password, and a flag in the operation would show only what its author claims. The server and the other devices accept every valid signature. An approval therefore stops a person who finds an unlocked app and does not know the master password. It does not stop someone who knows the password, or malware that can use the device's signing key.

### Notices

The signed operation in the log is the notification. The server cannot forge one, because a member must sign it, but the server can delay or hide it.

- When a device change that this client did not make itself enters the verified log, the client MUST store one notice for it. It MUST do so in the same atomic write that advances the verified head.
- The client MUST show the notice as soon as the app is unlocked. It MUST keep showing the notice until the user dismisses it on that device, also after a restart. One device MUST NOT dismiss a notice for another.
- The notice MUST say whether devices were added or revoked, which ones, and which device made the change. Members choose their own names, so two devices can have the same name. The notice MUST therefore let the user see the full `device_id`, and it MUST work when a name is missing.
- An operation holds no time. The notice MAY show when this device learned of the change. It MUST NOT present that as the time of the change.
- The notice SHOULD offer to revoke a device that the user does not recognize. That is a new device change with its own approval.
- If the operation names this device as the author but this client did not make it, the notice MUST say that someone else may have this device's signing key.
- The client MUST NOT create a notice from anything except a verified operation. An error code or an extra response field is only a claim.
- A new device creates notices only for changes after its own `device_add`. It MUST show the current member list when enrollment ends.

### When a device never sees a notice

A device that is off, offline, or frozen gets no notices. An online device gets none if the server hides the change. It cannot tell a hidden change from no change.

Until such a device learns of a revocation, it keeps the old member list. It accepts operations from the revoked device, and it encrypts new data with a key that the revoked device has. The hash chain limits how well the server can hide this: every later operation commits to the change, so the server must hide all of them too. At first, the device is only behind. When it accepts an operation that is not on the other branch, the logs are a fork, and the [limits above](#what-clients-cannot-detect) apply.

The client MUST therefore do the following:

- **On each device that knows of the change**, list the members that have not confirmed it. A member confirms a change when it signs a head statement or an operation that commits to a verified log containing the change. The list MUST say that a missing confirmation can mean a device that is off or a server that hides something. After a revocation, it MUST also say that the revoked device may still read what an unconfirmed device sends.
- **On every device**, show the [last seen](#what-clients-cannot-detect) list. A device that knows of the change signs only statements that commit to it. If the server delivers such a statement without the operations, the client reaches the status Incomplete, or Frozen if its own log already has another operation at that `seq` and has added the signer. If the server hides the statements too, the last seen entry for that device gets old. That is the only sign on the device that missed the change.
- **On both**, offer the [direct comparison](#what-clients-cannot-detect), which does not depend on the server.

A confirmation proves that the app on that device verified the change. It does not prove that a person read the notice. Whether the app should also warn after a fixed time is open as [SY-12](#open-questions).

## Device enrollment

An enrolled device, the **approver**, admits a **new device**. The server never vouches for a key. The QR code contains only public data, so a photograph of it gives no access.

1. The new device generates a signing key pair, a key-agreement key pair, and a 32-byte random nonce. The private keys never leave it. A device that already has an account uses the [device keys](vault-format.md#device-keys) of that account and generates only the nonce.
2. The new device shows a QR code of `enc("enrollment", protocol_version, signing_public_key, agreement_public_key, nonce)`. `enrollment_id` is the SHA-256 hash of those bytes. The app MUST also offer the same content as text, for a device without a camera. The new device then also shows a 20-digit request code.
3. The person scans the code with the approver, which MUST be unlocked and have the status Current. The approver runs the [key check](#key-check) on the signing key. If the content arrived as text, the person MUST type the request code from the new device's screen into the approver, and the approver MUST stop if it does not match the text.
4. The approver tells the person that the new device will be able to read the whole vault, and asks for an [approval](#approval) of this device. The app MUST NOT start this step from a link, a notification, or a server message.
5. After the approval, the approver appends a `device_add` operation. Its key packages let the new device read every epoch in the log.
6. After the commit, the approver sends an enrollment reply to `PUT /v1/vaults/{vault_id}/enrollments/{enrollment_id}`. The reply is encrypted to the new device's key-agreement key. It holds the server origin, `vault_id`, the hash of `genesis`, the head at the `device_add` operation, and the vault IDs of the logs that this log replaced. If there are more than 256 of those, it holds the newest 256.
7. The new device fetches the reply from `GET /v1/enrollments/{enrollment_id}`, from the server origin that the person typed. This request needs no session. If the new log replaces a vault on the device, it now follows [the rules for a new log](#when-another-device-meets-the-new-log) as well.
8. The approver shows a 20-digit code. The person **types it into the new device**. Both sides compute it as the first 16 bytes of `SHA-256(enc("enrollment-code", QR content, reply content))`, read as a big-endian integer, modulo 10^20.
9. If the code matches, the new device starts a session and fetches the log from `seq` 1. It verifies that the log contains the `genesis` and the head from the reply, and that the operation at that head is its own `device_add`. It then opens every key package and publishes a head statement. If one does not open, enrollment fails.

The code in step 8 proves to the new device that it joined the right vault. Without it, a hostile server could offer a vault of its own and collect whatever the person saves there. The person types the code because a "do they match?" button is easy to press without looking.

- The request code is computed like the code in step 8, from `enc("enrollment-request-code", QR content)`. It protects the text on its way to the approver. Without it, someone who changes the text gets the vault keys in step 5, before the check in step 8.
- The new device MUST NOT show the code that it expects in step 8, MUST NOT store user data in the vault before the code matches, and MUST stop the enrollment after three wrong attempts or 10 minutes. If it has no account yet and the user does not try again, it erases its new keys.
- If enrollment fails after step 5, the approver MUST first offer to try again. The new device shows a new QR code with the same keys. If a `device_add` in the log has exactly these two keys and the log has not revoked the device, the approver MUST NOT append another one. It sends a new reply that names the head at the existing operation, and steps 7 to 9 follow. This is not a device change, so it needs no approval. If the log contains the `device_id` in any other way, also as the author of `genesis`, the approver MUST stop and say why.
- An enrollment never replaces what a device knows about a log. The new device MUST refuse a reply for a vault that it has in its [archive](#the-archive). It MUST also refuse one for a vault that it still has, if it is frozen there or if its own log there contains its current `device_id`. The app then says that the device already has this vault, and nothing changes. If the device has the vault and comes back with new keys, it keeps its verified head, statements, evidence, notices, and outbox. The fetched log MUST extend that head and pass every [check](#checks-on-every-response) against them. Otherwise, the enrollment fails.
- If the user does not try again, the approver MUST offer to revoke the new device. The revocation needs its own approval. A device that this log revoked can return only with new device keys. They replace the [device keys](vault-format.md#device-keys) of its account, so the device also has to enroll again in every other vault that it syncs. The app on that device MUST say so before it creates them.
- The server MUST accept one reply for each `enrollment_id`, limit it to 16 KiB, delete it after 10 minutes, and return the same `404` for unknown and expired IDs.

A person can still be tricked into scanning an attacker's code. The master password does not help then, because the tricked person types it. The text in step 4 is the only defense before the device joins, so it needs a usability test. The [notice](#notices) on the other devices can reveal the mistake afterward. How the new device unlocks its local vault belongs to `docs/specs/vault-format.md` and to S3.

## Device revocation and key rotation

Revocation is one `epoch_change` operation. It removes the devices and replaces the vault key together, so no log state exists in which a revoked device can read new data.

1. The revoking device fetches, verifies, and merges the current log.
2. The user selects the devices to revoke, sees which members remain, and gives an [approval](#approval).
3. The device generates a new random vault key. It MUST NOT derive this key from an earlier key or from the account key.
4. It appends `epoch_change` with the revoked device IDs and one key package for each remaining member.
5. If the append fails with `head_mismatch`, it starts again at step 1. If the member list is the same, it skips step 2. If the member list changed, it MUST ask for a new approval. It MUST NOT send the new key to a device that the user has not seen in step 2.

In step 2, the client MUST list every member that a revoked device added, directly or through other devices, and MUST select those members for revocation by default. A stolen device could otherwise add a second one and keep its access.

After the operation:

- Every later operation by a revoked device is invalid. Clients and servers MUST reject it.
- Every `data` operation MUST use the new epoch. A client with unsent changes encrypts them again before it sends them.
- New item versions MUST use item keys that the revoked device never held.
- The client MUST tell the user to change the passwords that the lost device could read. Rotation protects only later data. It cannot take back what a device already has. The warning MUST include every change that a client sent before it learned of the revocation, because the server may have kept a rejected request that uses the old key.
- Every other member shows a [notice](#notices).

A client MAY append `epoch_change` with no revoked devices to rotate the key alone. A device MUST NOT revoke itself, because it would know the new key. Another device has to remove it.

A server that cooperates with a revoked device can hide the revocation from devices that have not seen it. [When a device never sees a notice](#when-a-device-never-sees-a-notice) says what the client does about it.

### The revoked device

`device_revoked` is a claim by an untrusted server. The app MUST NOT delete the vault, the keys, or unsent changes because of it. It stops syncing, tells the user, and offers to export the unsent changes. If the verified log contains the revocation, the app also offers to [start a new log](#starting-a-new-log). A stolen member could otherwise revoke every honest device and leave its user without sync.

## Starting a new log

A vault gets a new log in two cases. In both, the new log has a new `vault_id`, a new random vault key, epoch 1, one member, and no [agents](agent-access.md). No operation, statement, or key package of an old log is valid in it.

| | Replace a log | Restore a backup file |
| --- | --- | --- |
| When | At least one device still works, and its user wants to leave the status Frozen or Incomplete, or the log revoked the device. | Every device is lost. |
| Rules | This section | [Recovery](#recovery) |
| The user enters | The master password, as an [approval](#approval) | The Secret Key and the master password |
| Source of the items | The verified log and the outbox of this device | The backup file |
| `item_id` and `change_id` | Kept | New |
| Device keys | Kept | New on a device without an account |
| Old log | Stays in the [archive](#the-archive) of this device | Not on this device |

Guilherme decided in [issue #25](https://github.com/seirei-app/seirei-pass/issues/25) that a user can leave the lasting fork warning in this way without depending on other devices.

### Replace a log

The client MUST offer this in every [status](#what-the-client-does) except Current, and in every status if its own log contains its revocation. A server can also keep a client Incomplete without an unknown device, when it delivers a statement of a member and hides the operations. The number of members does not matter, and the device can be the only one. If the client could also restore the server's log or resume, the app SHOULD recommend that first, because every device then stays enrolled. If the device was revoked, the app MUST name the member that revoked it, and MUST say that the new log is a separate copy. This device gets no access to new data of the old log.

1. The app lists every other member of the old log. It MUST tell the user to do this on one device only, and to enroll the others from it. It MUST say that none of them is in the new log, that each one stays on the old log until the user enrolls it again, and that nothing tells them about the new log. It MUST also say that the new log lacks every change that this device has not verified, and MUST name the author of each payload that this device [cannot read](#payloads-that-do-not-decrypt). It MUST list every [agent](#agents-and-the-new-log) of the old log, and say that each one ends for this vault. It MUST show every [notice](#notices) that the user has not dismissed.
2. The app checks that the archive and the new vault fit together in the [limits of the account](vault-format.md#limits). If they do not, it MUST say so, and nothing changes. It MUST offer to delete an older archive, and to [restore a backup file](vault-format.md#restoring-a-backup) on a device without an account. That also ends the warning, but it brings no version history. If the archive and the vault fit, the user gives an [approval](#approval) for this new log.
3. In one atomic write, the client creates the new vault with its signed `genesis`, puts the [versions of the old vault](#what-the-new-log-contains) in the new outbox, and moves the old vault to the [archive](#the-archive). A crash leaves the old vault with its warning, or the new vault and a complete archive.
4. The approval ends with this write. The new vault opens and accepts edits without a server. It has no warning, because the evidence is about another `vault_id`.
5. To sync, the client [creates the vault](#create-a-vault) on a server. That can need an admission token. The app SHOULD offer to use another server, because the old one may have caused the fork. Until a server accepts the `genesis`, the app MUST say that the vault does not sync yet. If a server refuses it, nothing changes on the device.
6. The user [enrolls](#device-enrollment) each other device again, with one approval for each. If the archived log revoked that device, the app MUST say so before the approval.

The client MUST send nothing more to the old log. This also applies to a device change that it already signed, in place of the [rule for a cancelled change](#approval).

Turning sync off MUST NOT remove a warning, its evidence, or the list of replaced logs:

- If the client could offer a new log at that moment, turning sync off means to replace the log without steps 5 and 6. This includes the approval.
- A vault whose log replaced another one keeps its `vault_id` and its log when the user turns sync off. The client only stops using the server. It continues with the same log if the user turns sync on again.

### What changes and what stays

| Data | In the new log |
| --- | --- |
| `vault_id` | New random value |
| Log, `seq`, and members | A new `genesis` by this device, which is the only member |
| Agents | None. See [Agents and the new log](#agents-and-the-new-log). |
| Vault key and epoch | A new random key for epoch 1. The client MUST NOT derive it from an earlier key or from the account key. The old keys of every epoch stay in the archive, and no key package of the new log holds one. |
| Item keys | New for every version, because the client seals each version again for the new `vault_id` |
| `item_id`, `change_id`, timestamps, and `parents` | Kept. Only the vault settings item gets the new `vault_id` as its `item_id`. |
| Head, statements, evidence, matches, dismissals, and notices | Empty. The old ones stay in the archive. |
| Clock state | Kept |
| Device signing key, key-agreement key, and `device_id` | Kept. One pair of each serves [every vault on the device](vault-format.md#device-keys). Every signed operation and head statement names its `vault_id`, so none is valid in another log. |
| Account key, master password, Secret Key, and Emergency Kit | Kept |

**A new log does not remove someone who has this device's private keys.** That person can open the key package in the new `genesis`. The app MUST say this if a [notice](#notices) said that someone else may have the signing key. It MUST then recommend to [restore a backup file](#restore-after-losing-every-device) on a device without an account, which creates new device keys.

### What the new log contains

The client appends every version of its verified log, and then every unsent change, parents first. Each version keeps its `change_id`, `timestamp`, and `parents`. The client MAY set the body of a replaced version to `omitted`. Because replaced versions keep their IDs, an old version cannot come back as a conflict. A conflict of the old vault is still a conflict in the new one.

The client MUST NOT take a version from an operation that it did not apply, from its evidence, or from anything that a server sends. The other branch of a fork therefore does not enter the new log. A payload that the client cannot read stays in the archive.

Apart from the new `genesis`, the client copies only versions of items. It MUST NOT sign the device changes, key rotations, agent changes, or audit checkpoints of the old log again.

| Not sent when the log is replaced | On the device that starts the new log | On every other device |
| --- | --- | --- |
| Unsent change | Goes to the new outbox with the same `change_id` | Stays in the outbox of the old vault. When the device enrolls, it moves to the archive. It enters the new log only if the [user adds it](#when-another-device-meets-the-new-log). |
| Signed `data` batch, also one that the client may have sent | The batch goes to the archive, and the client MUST NOT send it again. Its versions go to the new outbox. | The same as an unsent change. When the device enrolls, the client MUST NOT send the batch again. |
| Signed device change or agent change, or an approval that is still open | The change goes to the archive, the client MUST NOT send it again, and the approval ends. If the change covers several vaults, only the part for this vault ends. The app MUST tell the user that the change does not apply to the new log, and that it may have taken effect in the old one if the client sent it. | The same, when the device enrolls |
| Version that is [too large](#limits) | Stays in the new outbox, and the app says that it cannot sync | The same as an unsent change |

### The archive

The archive holds everything that the client [stored](#what-the-client-stores) for the old vault: its log, items, vault keys, outbox, notices, statements, dismissals, and evidence. For [agents](agent-access.md), it also holds their operations, the exposure list, and the use log.

- It is read-only, except for the use log. The app adds [use records that were still waiting](#agents-and-the-new-log), and the [deletion of old use records](agent-access.md#delete-old-records) still applies. The client MUST NOT sync it, append to its log, end its warning, or make it active again.
- The app MUST let the user open it, and MUST show why the device left the old log.
- Apart from those old use records, the client MUST NOT delete any part of it by itself, and MUST NOT delete it because of a server's message. Only the user can delete it, in a separate action. Before that, the app MUST say that the evidence of the fork, the exposure list, and the use log are lost, and MUST list each version that no other vault on the device has. The exposure list can be the only record of which passwords an old agent could read.
- A backup file does not contain it, so a restore cannot make it active again.
- The client MUST NOT send any part of it to a server, except the versions that the user adds to the new log.

### Agents and the new log

The [agent access](agent-access.md#after-a-restore-or-a-new-log) specification requires that a new log contains no agents. An agent in the old log can have been added on a branch that the user did not see, and the token pins a position in the old log. The user therefore creates each agent again.

The following rules apply to every device when its old vault moves to the archive:

- The client MUST stop publishing for the agents of the old vault, and MUST delete their local bundles for it. It MUST do this again at each unlock until the bundles are gone.
- The app MUST NOT create an agent in the new log by itself. For each old agent, it MAY offer the old name and scope as a suggestion, because items keep their `item_id`. The expiry and the policies start again from the [defaults](agent-access.md#agent-details). The user [creates the agent](agent-access.md#create-an-agent) with an approval of its own. The agent gets a new key and a new token.
- An agent can have scopes in several vaults. Its token stays valid for the vaults whose logs were not replaced. The app MUST say so. Because a token cannot get another vault, the app SHOULD offer to create one new agent for all of them, and then to revoke the old one in the other vaults.
- A [revocation that is still pending](agent-access.md#revoke-an-agent) ends for this vault only, and its mark for this vault moves to the archive. The mark stays for every other vault of the agent, and the client still MUST NOT publish for the agent there. The app MUST say that the other devices on the old log do not know of the revocation.
- The app MUST add local use records that still wait to the use log in the archive. The [daily limit](agent-access.md#rate-limits) applies, so this can take several days. The archive gets no new checkpoint, so a record that no checkpoint covers stays there. The app does not fetch more records from the server, so it MUST show the use log of an old agent as possibly incomplete. The exposure list stays available.

**A new log does not revoke the old agents.** Their operations are still in the old log. An old token opens every bundle that it could open before. A device that is still on the old log can make new ones, and an agent with the server source can fetch them. The app MUST say so. It MUST recommend to enroll the other devices soon, and to change the passwords in the scope of an agent that the user does not trust.

### When another device meets the new log

The old log cannot announce the new one. A frozen device must not append to it, and such an operation would let one stolen member move all the others. Another device can meet the new log in these ways:

| Event | What the device does |
| --- | --- |
| The user enrolls it in the new log. | It recognizes from the enrollment reply that the new log replaces its own vault. It then follows the steps below. |
| A server sends an operation of the new log as part of the old one. | The `vault_id` is wrong, so this is an invalid log. The client enters the frozen state and applies nothing. |
| The user compares it with a device that left the old log. | That device does not reply. It says that a new log replaced the vault, and offers to enroll the asking device. |

Until then, the device continues on the old log and cannot know about the new one. On each member of the new log that has an archive, the app MUST show which members of the archived log are not in the new log yet, until the user dismisses that list.

The new log replaces a vault on the device if the reply names the ID of that vault, or the ID of a log that this vault itself replaced. The second case covers two devices that each started a new log from the same old one. A device that enrolls and has such a vault does the following, whatever its status is:

1. Before the user types the [enrollment code](#device-enrollment), the app MUST say that this is a new log, that it replaces the named vault on this device, and that the old vault will stop syncing. The code covers this information, so the server cannot change it.
2. When the enrollment succeeds, the client stores the new vault and moves the old one to its archive, in one atomic write. If the enrollment fails, the old vault stays as it is.
3. The new vault contains only what the new log contains. The client MUST NOT add anything from the archive by itself, not even its own unsent changes.
4. The app MUST show a message that says which device started the new log and that the old vault is in the archive. It MUST list each version whose `change_id` the new log lacks, and say for each one whether it was unsent or which device wrote it. The message stays until the user dismisses it, also after a restart. The list stays in the archive. The app MUST say that these versions are in no new [backup file](vault-format.md#backup-files) until the user adds them. It MUST also show every notice of the old vault that the user has not dismissed.
5. The user chooses versions to add, or none. The client appends the chosen ones as in [the new log](#what-the-new-log-contains). It first appends each missing version that they are based on. If the user did not choose that one, or its content is gone, its body is `omitted`. The [merge rules](#merge-rules) apply, so an item that both sides changed becomes a conflict that the user sees.

A `change_id` that is already in the new log is never appended again. Two devices can therefore add the same version, and it takes effect once.

### Why the server cannot end a warning

Every message from the server can be a lie, and a server that forked the log gains the most from a client that forgets it. If any reply could end the frozen state or the warning, a hostile server would send that reply exactly when the fork is real. The client therefore MUST NOT start a new log, archive a vault, or drop evidence because of a response, an error code, an extra field, or an operation of another vault.

A new log needs the master password, which the server never receives, and a `genesis` that this device signs. Another device enters it only through an enrollment, which the user confirms with a code that does not pass through the server.

This has limits:

- **The new log can get a warning too.** A hostile server can invent a statement or show an older head at no cost. It can do this again after every new log. Only another server, or no server, ends that.
- **The new log is one side of the fork.** It holds what this device had verified. If a stolen member wrote changes on that side, they are in the new log. The user has to check them.
- **The other members do not know.** They continue on the old log, and what they write there is not in the new log until the user adds it.

## Recovery

Guilherme decided how recovery works in the first version. It does not depend on the server, and it applies with or without sync. `docs/specs/vault-format.md` defines the contents and encoding of the Emergency Kit and of the backup file.

### What the app prepares

- During setup on the first device, the app MUST make an Emergency Kit. This is a printable PDF with the Secret Key as text and as a QR code, a space to write the master password by hand, and instructions.
- Setup MUST NOT complete until the user has proved that they saved the kit.
- The app MUST periodically write an encrypted backup file to a folder that the user chose. How often is open as [SY-11](#open-questions).
- A backup file MUST open only with both the Secret Key and the master password.
- The app MUST NOT offer recovery through a server, email, or security questions. Recovery through shares that other people hold, such as Shamir secret sharing, is deferred.
- Nobody can recover a forgotten master password. The app MUST say so before setup completes.

### Restore after losing every device

If at least one enrolled device still works, the user SHOULD [enroll](#device-enrollment) the new device from it and revoke the lost ones. That device has newer data than a backup file. The app MUST say so before it starts a restore.

If every device is lost, the user needs a backup file, the Secret Key from the kit, and the master password:

1. The user opens the backup file in the app on a new device and enters both secrets. The app MUST do this step and the next two without a server.
2. The app checks the complete file. If a secret is wrong or the file was changed, the app MUST report the failure and MUST NOT import a part of it.
3. The app creates new vaults and new device keys, as VF-8 requires. The vaults open and accept edits from now on. The app MUST show the date of the backup file and say that later changes are missing.
4. To sync again, the user enters the server origin and an [admission token](#create-a-vault). The kit holds neither, so the user gets them from the server's operator. For each vault, the app [starts a new log](#starting-a-new-log) and appends the restored items.
5. The user enrolls each further device, with one approval for each.

Neither the master password nor the Secret Key is ever sent to the server, as [Roles and trust](#roles-and-trust) requires.

### Why the restored device cannot rejoin the old log

A log accepts a new device only if a member signed its `device_add`. After every device is lost, no member is left to sign. The backup file holds no device key, so whoever opens one cannot act as a member. The server cannot make an exception, because every client would reject the operation. This has three results:

- **The old log stays as it was.** Nobody can revoke the lost devices there. A thief who can unlock one of them can still read and append to the old log.
- **The new log is separate.** It has a new vault ID, a new vault key, and no member of the old log. A lost device cannot read it, even with the server's help.
- **The old ciphertext stays on the server.** Version 1 has no request that deletes a vault. Only the operator can remove it.

If a device may be in someone else's hands, the app MUST tell the user to change the passwords that the device could read. If a lost device turns up, its vault is still the old vault. It can hold changes that the backup file lacks. The app MUST NOT merge it into the new vault without the user's decision.

### What a restored device cannot detect

- **What is missing.** Every change after the backup file was written is absent, and the app cannot list those changes.
- **Whether a newer backup file existed.** Someone who can write to the folder can delete the newest file or put back an older one, and the older one is valid. The user has to judge the date.
- **What the server holds.** The old log can be longer than the backup or have a different history. The restored device is not a member, so an honest server returns `404`. It also has no verified head for the old log, so it cannot check what a hostile server says. The app MUST NOT show a server's claim about the old log as a fact.

Rollback and fork detection starts again with the new `genesis`. From then on, it works as for every other log.

## Conflict resolution

### Change sets

The payload of a `data` operation is one encrypted change set. It holds one or more item versions that apply together. All of these fields are encrypted:

| Field | Type | Meaning |
| --- | --- | --- |
| `change_id` | 16 random bytes | Identifies this version forever |
| `item_id` | 16 random bytes | The item |
| `timestamp` | wall time and counter | See [Timestamps](#timestamps) |
| `parents` | sorted list of `change_id` | The versions that this one replaces |
| `body` | item content, `deleted`, or `omitted` | The complete new state of the item. `omitted` is allowed only for a replaced version that a client copies into a [new log](#what-the-new-log-contains). |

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

A missing key means that another member wrote a bad key package. Log validity cannot detect this, because only the recipient can open the package. To repair it, another member revokes the affected device and enrolls it again with new keys. These are two device changes with two approvals. A `device_add` has a package for every epoch, so the device can then read the payloads that it kept. Its unsent changes stay in its outbox.

## Metadata

The server and its hosting provider can see everything in this table.

| Visible data | Why it is needed | How it is reduced |
| --- | --- | --- |
| Vault ID, device IDs, enrollment IDs | Routing and access | Random values or hashes of random keys. No name, email address, or device name. |
| Device public keys, and which device added or revoked which | Access control | None. The server enforces the device list. |
| Which vaults share a device | A device uses one signing key | None. IP addresses show the same link. |
| That a new vault probably replaces an old one, after a recovery or a new log | Similar size, time, and IP address | None |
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

The suite has a server half and a client half, because the app and the server share no code. The hostile server suite and the client suite are the client half. Seirei Pass does not use GitHub Actions, so both halves run on a contributor's computer, through the repository's local check command.

- Before a merge, both halves MUST pass on the final commit of every pull request that changes the protocol, the server, or the client's sync code.
- The pull request MUST note the commit, the adapters that ran, and the result of each group. A group that did not run MUST be listed as not run.

GitHub does not enforce these rules, and a note is not proof. A reviewer who doubts a result can run the same command on the same commit.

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

The limits group also has to run against a deployed Workers Free project, because a run on a local computer does not show whether the work fits the CPU limit of that plan. This is a separate, manual run, because it needs a network and Cloudflare credentials:

- A maintainer MUST run it before the merge of a pull request that changes a limit or the work that the server does for an append. The pull request MUST note the result.
- The credentials MUST stay on the maintainer's computer. They MUST NOT appear in the repository, in the output of the command, or in the pull request.

No job repeats this run on a schedule. If Cloudflare changes a limit, nobody notices until the next run.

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
| HS-19 | Hides a device change, and everything after it, from one client | Current on that client, with no notice and an old "last seen" for the author. The author's device lists that client as unconfirmed. The direct comparison shows that the client is behind and names the change, or shows the fork if the client accepted other operations. |
| HS-20 | Hides a device change but delivers a later head statement | Incomplete, with no notice until the operation arrives. Frozen, fork, if the client's log already has another operation at that `seq` and has added the signer. |
| HS-21 | Claims a device change in an error or an extra field, with no operation | No notice, and no change to the verified state |
| HS-22 | Offers the old log, or claims about it, to a client that was restored from a backup file | No operation of the old log enters the new vault |
| HS-23 | Delivers a statement about another branch by a device that the client's log revoked | Frozen, fork |
| HS-24 | Delivers a statement by a device that the log does not contain, then the `device_add`, then a fork | Incomplete. Frozen, fork, when the log has reached the `seq` of the statement and contains the `device_add`, in either order. |
| HS-25 | Delivers 1,024 invented statements of unknown devices, then a real one, then adds its signer | Incomplete, also after a restart and after the `device_add`. The client stores 1,024 statements at most. |
| HS-26 | Delivers 65 statements of one device above the head, and then a fork at the `seq` of the dropped one | Incomplete at the fork. Frozen, fork, at the highest `seq` of the 65. |
| HS-27 | Delivers a statement in the name of an unknown device with a wrong signature, and then the `device_add` | Incomplete until the `device_add`, then Current |
| HS-28 | Delivers a statement by an unknown device with a wrong signature, the same statement with the right one, and then the `device_add` and a fork | As HS-24 |
| HS-29 | Delivers a valid operation of another branch in a reply that claims a longer log, and then the client's own branch | The client applies the operation. Frozen, fork, at the other operation. |
| HS-30 | Shows a fork, and then claims an old head that is an ancestor of the client's log | Frozen, fork. The app does not offer to restore the server's log. |
| HS-31 | Claims an old head in a reply that also holds a valid new operation, or sends that operation to a frozen client. After the user resumes, it shows another operation at that `seq`. | Frozen, rollback. Incomplete after the resume. Frozen, fork, at the other operation. |
| HS-32 | Invents a statement by an unknown device. The user compares with every other member, all with the same log, and dismisses the warning. The server then sends a copy of the statement, and later another one. | Incomplete. Current after the dismissal, after a restart, and after the copy. Incomplete after the other statement. |
| HS-33 | Shows two clients different branches, and delivers a statement by a device that joined only on the other branch. The user compares the two clients. | Frozen, fork. The app does not offer a dismissal. |
| HS-34 | As HS-33, but with a third client that is not on the other branch. The user first compares with the third client. | Incomplete after the match with the third client. The app does not offer a dismissal, and names the client on the other branch as missing. Frozen, fork, after a comparison with that client. |
| HS-35 | Delivers a statement by a device that joined only on another branch. The client's log revokes the member that enrolled it. The user compares with every other member, and dismisses the warning. The server then delivers another `device_add` of the unknown device, on the client's own branch. | Current after the dismissal, on a fork with the revoked device. The app has named this limit. Frozen, fork, after the `device_add`. |
| HS-36 | Delivers a second statement by an unknown device after all but one of the comparisons, with and without room for it | Incomplete after the last comparison. The app does not offer a dismissal until every member matches again. |
| HS-37 | Shows a fork, or invents a statement by an unknown device. It then says in an error or an extra field that the vault was reset or replaced. | The status does not change. No vault is archived, and no evidence is dropped. |
| HS-38 | Shows a fork. The user starts a new log, and the server then offers operations and statements of both old branches for the new vault. | Current after the start. An old statement changes nothing. Frozen, invalid log, after an old operation. No version of the other branch is in the new vault. |
| HS-39 | Refuses to create the new vault, or says `201` and does not store it | The new vault opens and accepts edits. The archive is complete. |
| HS-40 | Sends the `genesis` of a new log to a device that is still on the old log | Frozen, invalid log. Nothing is merged or archived. |
| HS-41 | Delivers a statement by a member above the head, hides its operations, and refuses every append | Incomplete. The app offers a new log, and the client is Current in it. |

### Client suite

These scenarios test the client's own rules, with an honest server or none.

| ID | Scenario | Expected result |
| --- | --- | --- |
| CL-01 | The user of an unlocked app adds a device, revokes a device, or replaces a log, and enters no password, a wrong one, or cancels | Nothing is signed or sent |
| CL-02 | The user makes a second device change right after the first | The app asks for the password again |
| CL-03 | `head_mismatch` during a device change | No new prompt if the change is the same. A new prompt if the members of a revocation changed. |
| CL-04 | The app locks or crashes after the approval | A stored signed batch is sent again unchanged. Signing anything needs a new approval. |
| CL-05 | Another device adds or revokes a device, and the client crashes at each step of the merge | Exactly one notice, which stays until the user dismisses it |
| CL-06 | A new device has no name, or the same name as another | The notice appears and gives access to the full `device_id` |
| CL-07 | An `epoch_change` revokes no device | No prompt and no notice |
| CL-08 | Setup, without proof that the kit was saved | Setup does not complete |
| CL-09 | Restore with no network | The vault opens and accepts edits. The app sends no request. |
| CL-10 | Restore with a wrong Secret Key, a wrong master password, or a changed file | An error, and nothing is imported |
| CL-11 | A restored device turns on sync | New vault ID, `genesis`, and device ID. A lost device gets `404` for the new vault. |
| CL-12 | Setup, approval, restore, and sync with planted secrets | No request contains the master password, the Secret Key, or a value derived from them |
| CL-13 | The user cancels a device change that is signed but not sent, and then the network returns | The change is never sent |
| CL-14 | Another member makes the same device change first | The client drops its own operation and does not report a bug |
| CL-15 | The log contains a device change that names this device as the author, but this client did not make it | A notice that says that someone else may have the signing key |
| CL-16 | A revocation covers two vaults, and the server refuses the operation for one | One prompt. The app shows the vault in which the device is still a member. |
| CL-17 | During a warning about an unknown device, the user enters a matching 40-digit code, or a reply that is for an earlier request, has a changed byte, or comes from an unknown device, a revoked device, or this device | The warning stays, and the app does not offer a dismissal. |
| CL-18 | The other device is ahead, and every hash matches | This is not a match. The client is Incomplete until its log reaches the head in the reply. After that, a new comparison with this device can match. |
| CL-19 | A new statement of an unknown device arrives between a request and its reply, with and without room for it | The client discards the request and every match, and does not accept the reply. |
| CL-20 | Before the last comparison, the log adds a member, or revokes one that has no match | The app asks for a match with the new member, and no longer asks for one with the revoked member. The other matches still count, also after a restart. |
| CL-21 | A device that is offline or frozen, and a device whose log contains its own revocation, get a request | The first two reply with their stored head statement. The third one does not reply. |
| CL-22 | One of the members is lost | The app does not offer a dismissal. After the revocation of that member and a match with every other one, it does. |
| CL-23 | The user revokes the only other device during the warning | The app does not offer a dismissal. |
| CL-24 | One comparison matches, and the next one finds a fork. The user then compares with the first device again. | Frozen, fork, also after the last comparison and after a restart |
| CL-25 | The only member left has the warning about an unknown device. Its user starts a new log and enrolls another device. | Current in the new log on both. The archive holds the statement. |
| CL-26 | The client crashes at each step of the start of a new log, or of an enrollment that replaces a vault | The old vault with its status, or the new vault and a complete archive |
| CL-27 | A device with an unsent change, a signed `data` batch, and a signed device change starts a new log | Each version is in the new log once, with its `change_id`. The old batch and the device change are never sent. |
| CL-28 | A device with unsent changes and another branch enrolls in the new log | The app names the replaced vault before the code. The new vault has none of these versions, and the message lists all of them, also after a restart. |
| CL-29 | After CL-28, the user adds one version of an item that the new log also changed | Only that version enters the new log, with `omitted` versions that it is based on. The item is in conflict. |
| CL-30 | A device that left the old log gets a comparison request for it | No reply. The app says that a new log replaced the vault. |
| CL-31 | The user deletes the archive | The app first names the evidence, the exposure list, the use log, and the versions that would be lost |
| CL-32 | Two devices each start a new log from the same old one. One of them then enrolls in the log of the other. | The app says that the new log replaces its vault. That vault moves to the archive, and the message lists its versions that the other log lacks. |
| CL-33 | A device with an account enrolls again, and the user types a wrong code three times. The user then tries again. | The log has one `device_add` for the device. The second try succeeds with a new reply and no new approval. |
| CL-34 | The user turns sync off for a vault that is frozen or Incomplete | The app asks for the master password and replaces the log. The archive has the evidence, and the vault does not sync. After sync is on again, a device that enrolls from the old log recognizes the new one. |
| CL-35 | A vault has agents with both sources, a pending revocation, and waiting use records. The user starts a new log, and a second device enrolls. | The app lists the agents before the approval. The new log has no agent. Neither device makes a bundle for an old agent, and their local bundles for the old vault are gone. The archive has the records and the exposure list. |
| CL-36 | After CL-35, the user creates one of the agents again from the suggestion | An approval, a new agent ID, and a new token. The old token gets nothing from the new vault. |
| CL-37 | An enrolled device gets a reply for a vault that it has, once while it is frozen, once while it is Current, and once with the vault only in its archive | It refuses each time. Its status, evidence, and outbox do not change. |
| CL-38 | The verified log of a device contains its revocation. Its user starts a new log. | The app names the member that revoked the device. After the approval, the device is Current in the new log. |
| CL-39 | The user starts a new log, and the archive and the new vault together exceed a limit of the account | The app says so before the approval, and nothing changes. |
| CL-40 | An agent has scopes in two vaults and a pending revocation. The user starts a new log for one of them. | The device publishes for the agent in neither vault, and the revocation is still pending in the other one. |

### Keep the tests honest

Each check MUST be seen to fail. The suite therefore includes broken servers and clients, and it passes only if they fail. At least these faults are needed: no compare-and-swap, a swap that compares `seq` only, an unconditional insert in a D1 batch, no K4 in the key check, last-writer-wins merging, a client that does not store its verified head, a client that accepts an unlocked session as an approval, a client that uses one approval for a different change, a client that stores a notice after the write that advances the head, a client that dismisses a warning without a comparison, a client that dismisses it after a match with only one of several members, a client that ends a warning because a server says so, and a client that adds its archive to a new log without asking.

## Invariants for the TLA+ model

The model has at least three devices. One can be revoked, and one more can be added. All of them can be lost, and a new device can then restore a backup file. A device can start a new log, and others can enroll in it. It has one hostile server and a network that loses, repeats, and delays messages. A device can crash between any two steps and restarts from its stored state. The model treats signatures and hashes as perfect. It treats an enrollment, an approval, a restore, and the start of a new log as one step each.

### Safety

| ID | Invariant |
| --- | --- |
| INV-1 | **No accepted rollback.** The verified log of a device only grows. Each earlier value is a prefix of each later value. The one exception is a device that moves the complete log to its archive and enters a new log. It never returns to the old one. |
| INV-2 | **Fork detected.** Suppose that the verified logs of two devices are not prefixes of each other, and that one of the two receives an operation or a statement that commits to the other's branch. (a) It is frozen as soon as its own log has reached that `seq`, and, for a statement, has also added the signer. The order of the two does not matter. This does not cover a statement that it [had no room to keep](#statements-that-the-client-cannot-check-yet). (b) Once its own log reaches that `seq`, it never shows Current, whoever signed the statement and whether or not it had room. The only exception is a statement that a [dismissal](#end-the-warning-about-an-unknown-device) covers, also as a drop, about a fork with a revoked device. INV-18 states it exactly. A reply in a signed comparison counts as received. |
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
| INV-14 | **Outbox safety.** A user's change is in the outbox, in the verified log, or in the archive from the moment it is saved, unless the device is revoked or lost, or the change was too large to send and the same user replaced it by editing that version again. |
| INV-15 | **No unannounced device change.** If the verified log of a device contains a device change from after that device joined, and the device did not make the change itself, the device has stored a notice for it. |
| INV-16 | **Approved changes only.** Each device change that a correct device signs, and each `genesis` that replaces a log, matches one approval for exactly that change. In one verified log, each approval matches at most one of them. |
| INV-17 | **A new log starts apart.** After a restore or a replaced log, no operation of an old log is in the new log, and no device is a member of the new log unless its `genesis` or a `device_add` in it says so. No agent of an old log is in the new log. |
| INV-18 | **A dismissal hides only a fork that a revoked device took part in.** Suppose that a device shows Current after a dismissal, and that it received an operation or a statement about another branch, at a `seq` that its log has reached. Then this was a statement, and it came before the dismissal. At the dismissal, the log had revoked a device that signed the statement or one of the operations of that branch that this log did not have. If the log has revoked no device, INV-2 (b) therefore holds without an exception. |
| INV-19 | **A new log absorbs nothing silently.** Each version in a log that replaced another one was in the verified log or the outbox of the device that started it, was saved in the new log, or was added from an archive by a user's choice. |
| INV-20 | **A new log starts complete.** A device that leaves a log has every version of its verified log and outbox, unchanged, in its archive. The device that started the new log also has each of them, unchanged, in the outbox or the verified log of its new vault. A body that became `omitted` counts as unchanged. |

A reply to a request that the client gave up on does not count as received. INV-2 needs a signer that is correct for the statements that the client drops, because only a correct device signs one history. INV-3 depends on the signed `prev_hash`. INV-13 needs a separate run with an honest server. That run MUST include statements of revoked devices. INV-15 says nothing about a change that the server hides.

### Liveness

With an honest server, fair scheduling, and an end to new edits, every member that is not lost reaches the same verified log, and its outbox holds only changes that are too large to send. No stored statement keeps it Incomplete. By INV-15, it then also has its notices. Nothing can be promised with a hostile server.

### What the model must show and cannot show

- The model MUST include runs in which each invariant is broken on purpose, by removing one rule at a time.
- The model MUST include the earlier rules and wording of INV-2, INV-14, and the liveness property as runs that fail, so that nobody restores them by mistake. [R-002](../empirical-research.md#r-002-does-the-sync-protocol-keep-its-promises-in-a-bounded-model) explains them. The same applies to the earlier rule that a match with one member is enough, see [R-004](../empirical-research.md#r-004-does-a-match-with-every-member-close-the-gap).
- The model MUST include HS-04, HS-19, and HS-35 as reachable states, to document the limits of fork detection, of notices, and of a dismissal.
- The model MUST include a state in which a client is Current after a dismissal. INV-18 would otherwise also hold if nobody could dismiss anything.
- The model MUST include states in which a device is Current in a new log after a fork, also a device that was the only member left. It MUST include runs that fail because a client ends a warning on the server's word, or adds the other branch to the new log without the user.
- The model does not cover the code, cryptography, metadata, or the steps inside an enrollment. The [threat model](../threat-model.md#how-to-check-these-properties) assigns enrollment and key secrecy to a protocol verifier such as ProVerif or Tamarin.

## Open questions

Only Guilherme can close these. The IDs `V`, `S`, and `P` refer to the [project goals](../project-goals.md#open-questions-for-guilherme), and `TM` refers to the [threat model](../threat-model.md#open-questions). This page also proposes answers to the open part of TM2 and to TM3, TM5, and TM9. They are proposals until Guilherme accepts them. TM7 is decided: the [Ed25519 verification rule](#ed25519-verification-rule) applies.

| ID | Question | What this page does until then |
| --- | --- | --- |
| SY-1 | Does the first version include sync (V1), and will the project run a hosted server (V2)? | The protocol works in every case. A hosted server also needs quotas, abuse handling, and an account system, which are not designed. |
| SY-2 | Answered in [issue #12](https://github.com/seirei-app/seirei-pass/issues/12). The person restores a backup file with the Emergency Kit and the master password, and can then enroll to sync again. This page does that with a new log. | See [Recovery](#recovery). |
| SY-3 | What does the user see when two devices edited one item offline (V3)? | Every version is kept, and one is displayed by a fixed rule. The screen and field-level merging are open. |
| SY-4 | Should an edit win over a deletion that happened at the same time? | Yes, because the other choice can lose data. |
| SY-5 | Answered. The app uses `crypto.awslc`, and our own [`seirei.crypto`](../../crypto/README.md) binding for what that package leaves out. [Issue #16](https://github.com/seirei-app/seirei-pass/issues/16) and the [vault format](vault-format.md#decisions) record the decision. | The app needs the `crypto.awslc` row of the [platform table](#how-to-implement-the-rule-on-each-platform). `crypto.awslc` runs the [key check](#key-check) since BLOOD 0.0.29. The app still runs its own, in [`vault/crypto.blood`](../../vault/crypto.blood). |
| SY-6 | Answered in [issue #12](https://github.com/seirei-app/seirei-pass/issues/12). Every enrolled device may add and revoke devices, but only after the person enters the master password again for that change. Every other device shows a notice. | See [Device changes](#device-changes). |
| SY-7 | Is typing a 20-digit code during enrollment acceptable, and how do desktops without a camera enroll (P7)? | The code is required. The QR content is also available as text, with a second code to type. |
| SY-8 | Are the padding sizes and the upload delay worth their cost? | Both apply as written. |
| SY-9 | What should the app do after it detects a rollback or a fork (TM8)? | It freezes sync, keeps local editing, and offers the three ways to continue. |
| SY-10 | Should the Secret Key or the account key change after a device is revoked (TM1)? | This page replaces only the vault key and requires VF-4. `docs/specs/vault-format.md` must say what else changes. |
| SY-11 | How often does the app write a backup file, how many does it keep, and does every device write them (V5)? | It says only "periodically". A longer interval loses more changes when every device is lost. |
| SY-12 | After how long should the app warn that a device has not confirmed a device change, or that another device's last seen entry is old? | It shows both lists and has no warning that depends on time. |
| SY-13 | Should cryptography enforce the approval, so that an unlocked app cannot sign a device change without the master password? | Only the app enforces it. A signing key that opens with the master password alone would be stronger, and it would change the vault format and the log. |
| SY-14 | Answered in [issue #23](https://github.com/seirei-app/seirei-pass/issues/23). A person can end the warning that a statement by an unknown device causes, but only after a direct comparison. SY-15 says with which devices. | See [End the warning about an unknown device](#end-the-warning-about-an-unknown-device). |
| SY-15 | Answered in [pull request #24](https://github.com/seirei-app/seirei-pass/pull/24). A dismissal needs a match with every current member of the device's own log. A lost device must be revoked first, and the dismissal stays blocked until then. | See [Which matches count](#which-matches-count). |
| SY-16 | Answered in [issue #25](https://github.com/seirei-app/seirei-pass/issues/25). The user starts a new log from this device, with the master password and without any other device. This also works on the only device that is left, which can then enroll others. | See [Starting a new log](#starting-a-new-log). |
| SY-17 | Deferred. Should an independent witness on another provider sign log heads together with the server, as in [Certificate Transparency](https://www.rfc-editor.org/rfc/rfc9162)? A client could then require both signatures, and a server could fork a log only if the witness helps. This needs answers about who runs the witness, what it learns, and what a client does when it is offline. | Not designed and not in version 1. Devices find a fork through [head statements](#head-statements) and [direct comparisons](#what-clients-cannot-detect). |

Version 1 leaves out these features on purpose: log compaction, vault deletion through the API, file attachments, sharing between people, recovery through other people, and push notifications. [Notices](#notices) do not need push, because each device creates them from its own log. Until compaction exists, deleted and replaced ciphertext stays on the server. The payload hash in the header lets a later version remove old payloads without breaking the chain.

## Evidence

The facts below support the [Ed25519 rule](#ed25519-verification-rule), the D1 warning, the merge rules, and the rules for [device changes](#device-changes). They were collected on 2026-12-30 on macOS with an Apple M4 Max. The scripts were throwaway prototypes and are not in the repository. The first implementation pull request should add them as permanent vectors and tests, with an entry in the [research log](../empirical-research.md).

- **Measured: native verifiers disagree.** An independent RFC 8032 implementation generated 45 vectors that cover ED-03 to ED-13 and most of ED-01, ED-02, and ED-15. They ran in Node 26.8.1 (OpenSSL 3.5.7), Bun 1.4.2, Deno 2.7.14, `workerd` 2026-12-27 with the flag on and off, and BLOOD 0.0.28 `std.crypto`. The [platform table](#how-to-implement-the-rule-on-each-platform) lists the differences.
- **Measured: the rule removes the disagreement.** With the wrapper, all of these runtimes gave the expected result on all 45 vectors.
- **Measured: the D1 warning is real.** In SQLite, an unconditional insert followed by a conditional `UPDATE` left an orphan row, and the next valid append failed. The conditional insert did not. This ran in Node's SQLite, not in D1.
- **Measured: the merge rules hold in simulation.** 4,000 random runs with three devices, wrong clocks, and lost replies found no divergence, lost edit, or false alarm. Versions of the rules without compare-and-swap, with last-writer-wins, and with deletions that win by time all failed. These runs did not cover revocation, crashes, or head statements.
- **Measured: a review broke the first draft, and the corrected rules resist the same attacks.** A second model covers missing parents, parent cycles, logs of several pages, late replies, a fork hidden behind newer statements, and the repair of a restored server. All scenarios pass. Five variants, each with one rule removed, fail. Enrollment, revocation races, and bad key packages were corrected in the text but not modeled again.
- **Measured: the approval and notice rules hold in a small search.** A script visited every state with two correct devices, one stolen member, up to three signed operations, and up to two approvals. It included crashes, lost replies, and a server that shows each device any valid branch. INV-15 and INV-16 held in all 287,871 states. A device that missed a revocation and then accepted an operation from the revoked device was reachable, as HS-19 describes. Three variants failed: no approval, an approval that covers any change, and a notice in a later write. The script did not cover restores, several vaults, a cancelled change, a stolen signing key, `epoch_change` without a revocation, or the enrollment messages.
- **Sourced: `webcrypto_ed25519_spec_verify`.** The name, date, and effect come from the [Cloudflare documentation](https://developers.cloudflare.com/workers/configuration/compatibility-flags/#ed25519-cryptosubtleverify-returns-false-for-small-order-points-and-wrong-length-signatures) and the [`workerd` source](https://github.com/cloudflare/workerd/blob/main/src/workerd/io/compatibility-date.capnp).
- **Measured on 2026-12-31: `crypto.awslc` in BLOOD 0.0.29 checks the key.** [R-014](../empirical-research.md#r-014-does-blood-0029-change-what-the-vault-core-relies-on) compares both BLOOD providers in 0.0.28 and 0.0.29 on Linux x86_64. In 0.0.30, every result is [the same](../empirical-research.md#r-017-does-blood-0030-change-the-cryptography-the-vault-format-or-the-wiping).
- **Not tested.** Deployed Cloudflare Workers, deployed Vercel Functions, and real D1.
