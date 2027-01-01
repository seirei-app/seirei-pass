# Vault format and key hierarchy

- Format version: 1
- Status: Draft. The [vault core](../../vault/README.md) implements accounts, items, [pairings](#type-14-pairing), and [local storage](#local-storage). Nothing implements the values for sync, backup files, the Emergency Kit, key changes, or migration yet.

This document specifies how Seirei Pass derives keys, encrypts vault data, encodes it as bytes, and stores it on a device. Two implementations that follow it, one in BLOOD and one in TypeScript, produce the same bytes from the same inputs.

It proposes an answer to TM1 in the [threat model](../threat-model.md#open-questions). That answer is not final until Guilherme accepts it. [Decisions](#decisions) lists what Guilherme has decided, including TM6.

An app MUST NOT store real passwords in this format until all of these are true:

- Guilherme has answered the [open questions](#open-questions-for-guilherme) that affect version 1.
- The [test vectors](test-vectors/README.md) exist, and the app passes them.
- The review in question S4 of the [project goals](../project-goals.md#security) is done.

Version 1 can change without a migration until then.

## Scope

| Topic | Owner |
| --- | --- |
| Key derivation, key hierarchy, and encryption | This document |
| Encoding rules for every signed, hashed, or encrypted structure | This document |
| The bytes of an item version, a key package, and a sealed change set | This document |
| Files on the device, crash safety, and format migration | This document |
| The Emergency Kit and encrypted backup files | This document |
| Operation log, device membership, merge rules, and server API | [Sync protocol](sync-protocol.md) |
| Device enrollment, and when to rotate a vault key | [Sync protocol](sync-protocol.md) |
| The Ed25519 validation rule | [Sync protocol](sync-protocol.md) |
| Adversaries, security goals, and residual risks | [Threat model](../threat-model.md) |

The app sends no file that this document defines to a sync server. The sync protocol carries only [item versions](#item-version) inside [sealed change sets](#sealed-change-set), and [key packages](#key-package). It names the fields of its own structures and uses the [encoding](#encoding) of this document for their bytes.

## Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.html), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.html)) when, and only when, they appear in all capitals.

| Notation | Meaning |
| --- | --- |
| `a \|\| b` | The bytes of `a` followed by the bytes of `b` |
| `x[i..j]` | Bytes `i` up to but not including `j`, counted from 0 |
| `"text"` | The ASCII bytes of the text, with no terminator |
| `0x00` | One byte with that value |
| `random(n)` | `n` bytes from the operating system's cryptographic random generator |

If `random` fails, the operation MUST fail. An app MUST NOT fall back to another source.

## What the format protects

The format aims for these properties:

- Nothing that the app sends to a sync server helps anyone test a guess of the master password.
- A backup file opens only with both the master password and the Secret Key.
- A person who changes, swaps, or renames an encrypted object cannot make the app accept it as a different object.
- A revoked device cannot derive a later vault key from anything that it holds.
- A crash during a save leaves the state before the save or the state after it.

The format does not provide these properties:

- **The Secret Key does not protect a stolen device.** The device stores it, so only the master password and the cost of Argon2id protect a locked vault on that disk. The Secret Key protects a [backup file](#backup-files), which does not contain it.
- **The files alone cannot reveal a rollback.** Someone who puts back a full copy of an old account directory rolls the device back, and the old password opens it. This is T20 in the [threat model](../threat-model.md#devices).
- **Rotation protects later data only.** A revoked device may have kept everything that it could read.
- **A forgotten master password is unrecoverable.** So is a Secret Key if every device and every copy of the Emergency Kit is lost. [Recovery](#recovery) says what the app offers instead.

## Algorithms

Version 1 uses one fixed set of algorithms. Objects carry no algorithm identifier, so an attacker cannot select a weaker one.

| Use | Algorithm |
| --- | --- |
| Password stretching | Argon2id, version `0x13` ([RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html)) |
| Subkeys | HKDF with SHA-256 ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html)) |
| Encryption | AES-256-GCM, 96-bit nonce, 128-bit tag ([NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)), inside a [sealed box](#sealed-boxes) or HPKE |
| Object names and checksums | SHA-256 |
| Delivery of a vault key to a device | HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html)) with X25519, HKDF-SHA-256, and AES-256-GCM |
| Device signatures | Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html)). See [Device keys](#device-keys). |

### Decisions

Guilherme made these decisions, and [pull request #13](https://github.com/seirei-app/seirei-pass/pull/13) records them:

- The app's crypto provider is `crypto.awslc`, which links AWS-LC. This answers the first part of S2 in the [project goals](../project-goals.md#security). Its bindings are still unaudited.
- Encryption uses AES-256-GCM with a new key for each encryption. This answers TM6 in the threat model.
- Argon2id comes from the reference implementation in C, `phc-winner-argon2`, which `crypto.awslc` calls through FFI. AWS-LC has no part in it, so it needs its own review.

In [issue #26](https://github.com/seirei-app/seirei-pass/issues/26), Guilherme also approved an Argon2id cost of 256 MiB and 3 passes for new accounts, until the measurement in [F4](#open-questions-for-guilherme).

The decisions have these consequences:

- The app MUST reach all cryptography through one small interface, so that the provider can change without a change to the format.
- `scripts/check` MUST run the [Wycheproof vectors](test-vectors/README.md#when-the-vectors-run) against `crypto.awslc`, because BLOOD's own run does not cover it.
- The app MUST run its own public key check, and MUST NOT rely on the one in `crypto.awslc`. See [Signature validation](#signature-validation).
- `crypto.awslc` does not expose X25519, HKDF, SHA-256, or a constant-time comparison. They come from our own binding to the same AWS-LC. See [F7](#open-questions-for-guilherme).

### Notation for HKDF

`HKDF-Extract(salt, ikm)` and `HKDF-Expand(prk, info, length)` below always use SHA-256. A provider that has HMAC-SHA-256 but no HKDF can build both functions from RFC 5869.

[Appendix A](#appendix-a-what-blood-provides) lists what BLOOD offers for each algorithm. [Rationale](#rationale) explains the choices.

## Encoding

Every structure has a fixed list of fields in a fixed order. There are no optional fields, no maps, no field tags, and no alternative number formats. Each value therefore has exactly one encoding.

| Type | Encoding |
| --- | --- |
| `u8`, `u16`, `u32`, `u64` | Unsigned, big-endian, 1, 2, 4, or 8 bytes |
| `bytes[n]` | Exactly `n` bytes |
| `bytes` | `u32` length, then that many bytes |
| `str` | `bytes` that hold well-formed UTF-8 |
| `list<T>` | `u32` element count, then the elements |
| `id` | `bytes[16]`, not all zero |
| `time` | `u64` milliseconds since 1970-01-01T00:00:00Z |

These rules apply to every structure:

- A `u64` MUST be at most 9007199254740991 (2^53 - 1), so that a JavaScript number can hold it.
- An encoder MUST write a `str` as the UTF-8 bytes that it was given. It MUST NOT normalize the text or add a byte order mark. A byte order mark that is already in the text is an ordinary character.
- Where a rule says that a `bytes` value holds text, invalid UTF-8 is `E_UTF8`. A decoder checks it when it reads the value.
- A `str` MUST NOT contain a surrogate code point. TypeScript code MUST reject a string with a lone surrogate before it encodes the string.
- A sorted list MUST be in strictly ascending order of the unsigned bytes of its key. Strict order also rules out duplicates.
- A `time` is for display. An app MUST NOT use it for a security decision.

An `id` is `random(16)`, except for `secret_key_id` and the two reserved [item types](#item-type-numbers). An app MUST NOT derive an `id` from a name, a URL, or a time.

### Labelled values

A value that is signed, hashed, or used as context for a key starts with a label:

```text
enc(label, field, field, ...) = label || 0x00 || the encoding of each field in order
```

A label is printable ASCII text, so it has no zero byte. Each field has a type from the table above. A field whose length can vary MUST be a `bytes`, a `str`, or a `list`, so its length comes first. Two different lists of fields therefore never have the same encoding. Each kind of structure has its own label, so bytes of one kind never pass as another kind. Labels in this document start with `seirei-pass/v1/`. Labels in the sync protocol start with `seirei-pass/sync/v1/`. Labels that start with `seirei-pass/extension/v1/` are reserved for the [browser extension](browser-extension.md). To decode a labelled value, compare the label and the zero byte first, and then follow the [decoder rules](#decoder-rules). A wrong label is `E_VALUE`.

### Object header

Every file in this format, except the lock file and the [block files](#blocked-pairings), starts with this header:

| Offset | Field | Type | Value |
| --- | --- | --- | --- |
| 0 | `magic` | `bytes[4]` | `53 52 50 56`, which is `SRPV` in ASCII |
| 4 | `format_version` | `u16` | 1 |
| 6 | `object_type` | `u16` | See [Files](#files) |

### Decoder rules

A decoder reads untrusted bytes. It MUST accept only the exact bytes that an encoder could produce, and it MUST reject everything else with one error from this table:

| Error | Condition |
| --- | --- |
| `E_MAGIC` | The first 4 bytes are wrong. |
| `E_VERSION` | The format version or the KDF version is not supported. |
| `E_TYPE` | The object type is not the type that the caller asked for. |
| `E_LIMIT` | A length or a count is outside its [limit](#limits). |
| `E_TRUNCATED` | The input ends before a field does. |
| `E_TRAILING` | Bytes remain after the last field. |
| `E_VALUE` | A field holds a forbidden value: an all-zero `id`, a `u64` that is too large, or a value that the field's description rules out. |
| `E_UTF8` | A `str` is not well-formed UTF-8. |
| `E_ORDER` | A sorted list is out of order or has a duplicate. |
| `E_PADDING` | The [padding](#padding) is wrong. |
| `E_CHECKSUM` | A checksum does not match. |
| `E_KDF_PARAMS` | An Argon2id parameter is outside its bounds. |
| `E_PASSWORD` | The password breaks a [password rule](#master-password). |
| `E_SECRET_KEY` | The text is not a valid [Secret Key](#secret-key), or it is not the one that the keyset needs. |
| `E_COMMITMENT` | The key or the purpose is wrong for this sealed box. |
| `E_AUTH` | The AES-GCM tag does not match, or HPKE fails. |
| `E_CONTEXT` | An object is not the one that its reference names, or two parts of the account disagree. |
| `E_HASH` | A file's bytes do not match its name, or a file that the account needs is missing. |
| `E_KEY_PAIR` | A stored public key does not belong to its private key. |

A decoder MUST follow this order, and it MUST report the first error that it meets:

1. Read the fields in order. For each field, check the space that remains, and then check the value.
   - For a length, check the limit first, then the remaining space. Do both before allocating memory.
   - For a count, check only the limit. Each element then checks its own space.
   - For a sorted list, check the order of each element right after reading the whole element.
2. After the last field of the outermost structure, check for trailing bytes.
3. Check the rules that involve more than one field, in the order of the fields.
4. Find the key that opens the object, by its ID. If the app does not have that key, fail with `E_CONTEXT`. A keyset has no such ID.
5. Open the sealed boxes in order. For each one, check the commitment and then the tag.
6. Remove the padding, and decode the plaintext with steps 1 to 3.
7. Compare the object with the reference that led to it.

A part of a structure that has no length of its own, such as an item version in a change set, follows the same steps without step 2. An encoded item version that is longer than its limit is `E_LIMIT` after its last field. An input that is shorter than its label is `E_VALUE`.

A decoder MUST NOT return part of an object. It MUST NOT return plaintext before the tag is verified. An error MUST NOT contain a password, a key, or plaintext. A decoder MUST read text with a strict UTF-8 decoder that keeps a byte order mark. In TypeScript, that means `new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })`.

### Limits

| Value | Minimum | Maximum |
| --- | --- | --- |
| Normalized password | 1 byte | 1,024 bytes |
| Item title | 0 bytes | 1,024 bytes |
| Tags per item | 0 | 64 |
| Tag | 1 byte | 256 bytes |
| Fields per item | 0 | 1,024 |
| Field label | 0 bytes | 1,024 bytes |
| Field value | 0 bytes | 131,072 bytes |
| Origin of a website | 1 byte | 300 bytes |
| Parents of an item version | 0 | 256 |
| Encoded item version | | 261,120 bytes |
| Item versions in a change set | 1 | 1,024 |
| Vaults per account | 0 | 256 |
| Vault keys per account, old epochs included | 0 | 4,096 |
| Item versions per account, deleted items included | 0 | 100,000 |
| Sync state of a vault, before sealing | 0 bytes | 16,777,216 bytes |
| Sync record, before sealing | 0 bytes | 1,048,576 bytes |
| Sync records per account | 0 | 100,000 |
| Pairings per account | 0 | 16 |
| Name of a pairing | 1 byte | 256 bytes |
| Use log segments per account | 0 | 16,384 |
| Parts of exposed versions per account | 0 | 4,096 |
| Manifest, before sealing | 156 bytes | 16,777,216 bytes |
| Item versions in a backup | 0 | 100,000 |
| Backup content | 8 bytes | 27,000,000,000 bytes |

The limit of pairings counts the entries of one manifest. A pairing that the same save removes does not count.

A manifest at every maximum count has 16,413,084 bytes, so the counts always reach their limits first. A reader also accepts the 80 bytes of [an earlier draft](#manifests-of-the-earlier-draft).

The largest item version fits in the largest sync payload, 256 KiB. A writer MUST check every limit before it writes. If a change from another device would pass a limit of the account, the app MUST stop before that change and report it. It MUST NOT drop the change.

## Master password and Secret Key

Two secrets unlock an account on a device. The person remembers the master password. The first device generates the Secret Key.

Each device protects its own files with its own salt and its own account key. Nothing derived from either secret is shared between devices, so a password change on one device does not change the others. The app MUST say so when the person changes the password.

### Master password

The app turns the typed password into bytes with these steps, in this order:

1. Reject the text if it contains a surrogate code point.
2. Reject the text if it contains a code point that is unassigned (`Cn`) or a control character (`Cc`) in Unicode 16.0.0.
3. Replace every code point of category `Zs` in Unicode 16.0.0 with U+0020.
4. Normalize the text to NFC.
5. Encode it as UTF-8.
6. Reject the result if its length is outside the limits.

Every rejection is `E_PASSWORD`. The app MUST NOT trim the password, change its case, or cut it to a shorter length. It MUST tell the person when it rejects a password, and it MUST NOT alter the password silently.

These steps follow the OpaqueString profile of [RFC 8265](https://www.rfc-editor.org/rfc/rfc8265.html) in its use of NFC and its handling of spaces. Unicode [guarantees](https://www.unicode.org/policies/stability_policy.html) that a string of assigned characters keeps its normalized form in later versions. Step 2 pins the repertoire, so a Unicode update cannot lock a person out.

This document sets no strength policy. The app MUST show that the master password alone protects a stolen device.

### Secret Key

The Secret Key is `random(16)`, which is 128 bits. The first device generates it. The person never chooses it. On a later device, the app MUST ask for the existing Secret Key and MUST NOT generate another one.

`secret_key_id` is an `id` that names one Secret Key. Every device computes the same value:

```text
secret_key_id = SHA-256(enc("seirei-pass/v1/secret-key-id", secret_key: bytes[16]))[0..16]
```

It does not help an attacker, because nobody can search 2^128 Secret Keys.

The app shows a Secret Key as text:

```text
check   = SHA-256("seirei-pass/v1/secret-key-check" || 0x00 || secret_key)[0..4]
payload = secret_key || check
text    = "SP1-" and then the 32 base32 characters of payload in groups of 4, joined by "-"
```

The base32 alphabet is Crockford's, `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, with the most significant bits first and no padding. The text looks like `SP1-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`.

To read a typed Secret Key, the app follows these steps:

1. Remove every U+0020 and every `-`.
2. Change ASCII lowercase letters to uppercase.
3. Replace `O` with `0`, and replace `I` and `L` with `1`.
4. Require exactly 35 characters: `SP1`, and then 32 characters from the alphabet.
5. Decode the payload, and compare `check`.

Any failure is `E_SECRET_KEY`. The app MUST report a mistyped Secret Key separately from a wrong password.

This text is the only written form of a Secret Key. The [Emergency Kit](#emergency-kit) and its QR code use it without any change.

These rules cover storage:

- Each enrolled device stores the Secret Key in a [Secret Key file](#type-8-secret-key-file). The file is not encrypted, because the app needs it before it can unlock the account.
- Whether the app uses the operating system's credential store instead of the file is open as [F5](#open-questions-for-guilherme). If it does, the name of the entry MUST contain the `account_id` and the `secret_key_id`. The app writes, reads, and deletes the entry in the same steps as the file.
- The Secret Key MUST NOT be sent to a sync server in any form, including a hash or its `check` value. It MUST NOT appear in a log, a crash report, or an error message.
- An unlocked app MUST let the person see the Secret Key and make a new Emergency Kit after they enter the master password.

### KDF parameters

`KdfParams` is a versioned record. It is 30 bytes long.

| Field | Type | Value for new accounts | Accepted |
| --- | --- | --- | --- |
| `kdf_version` | `u16` | 1 | 1 |
| `mem_kib` | `u32` | 262,144 (256 MiB) | 65,536 to 1,048,576 |
| `iterations` | `u32` | 3 | 3 to 10 |
| `parallelism` | `u32` | 1 | 1 |
| `salt` | `bytes[16]` | `random(16)` | Any |

Guilherme approved 256 MiB and 3 passes [for now](#decisions). [F4](#open-questions-for-guilherme) stays open until the measurement that it asks for. `parallelism` is 1 because the provider computes all lanes on one thread. See the [rationale](#rationale). Each keyset stores its own parameters, so the app can raise them later without a new format version.

`kdf_version` 1 names the whole derivation in the next section, not only Argon2id. An unknown version is `E_VERSION`. A parameter outside its bounds is `E_KDF_PARAMS`.

An app MUST check the bounds before it runs Argon2id. The lower bounds reject a weak record, whoever wrote it. The upper bounds stop a changed file from exhausting memory.

An app MUST generate a new salt each time it writes a new keyset. It MUST NOT write a `mem_kib` or an `iterations` lower than the value it replaces.

### Unlock key

```text
stretched  = Argon2id(password = normalized password, salt = salt, m = mem_kib,
                      t = iterations, p = parallelism, version = 0x13, length = 32,
                      no secret value, no associated data)
prk        = HKDF-Extract(salt = salt, ikm = stretched || secret_key)
unlock_key = HKDF-Expand(prk, "seirei-pass/v1/unlock-key" || 0x00 || account_id, 32)
```

Both parts of `ikm` have a fixed length, so the boundary between them is not ambiguous. An attacker who lacks either secret cannot compute `unlock_key`.

The unlock key MUST NOT leave the device. An app MUST NOT use it, or anything derived from the password, to authenticate to a server.

## Key hierarchy

```mermaid
flowchart TD
    P[Master password] --> A[Argon2id]
    A --> H[HKDF]
    S[Secret Key] --> H
    H --> U[Unlock key]
    U -->|seals| K[Account key, one per device]
    K -->|seals| V[Vault key, one per vault and epoch]
    K -->|seals| D[Device private keys]
    K -->|seals| M[Manifest, sync state, and sync records]
    K -->|seals| E[Pairing signing seed, one per browser pairing]
    K -->|seals| B[Backup key, one per backup file]
    B -->|seals| BC[Backup content]
    V -->|seals| I[Item key, one per item version]
    I -->|seals| C[Item version on disk]
    V -->|seals| X[Change set for sync]
    X2[Other device's agreement key] -->|HPKE| V
```

| Key | Size | Origin | Key ID |
| --- | --- | --- | --- |
| Unlock key | 32 bytes | Derived at unlock, never stored | The `KdfParams` in the keyset |
| Account key | 32 bytes | `random(32)` on each device | `account_key_id` |
| Vault key | 32 bytes | `random(32)` | `vault_id` and `epoch` |
| Item key | 32 bytes | `random(32)` | `change_id` |
| Backup key | 32 bytes | `random(32)` | `backup_id` |
| Device signing seed | 32 bytes | `random(32)` | `device_id` |
| Device agreement key | 32 bytes | `random(32)`, an X25519 private key | `device_id` |
| Pairing signing seed | 32 bytes | `random(32)`, one for each [pairing](#type-14-pairing) | `pairing_id` |

These rules apply:

- The unlock key, the device private keys, and the pairing signing seeds MUST NOT leave the device, even in encrypted form.
- No key in this table ever goes to the browser extension. The extension gets only the public key of a pairing signing seed.
- The account key MUST leave the device only inside the keyset of a [backup file](#backup-files).
- A vault key MUST leave the device only in a [key package](#key-package).
- Each new keyset MUST have a new account key. A keyset and its account key therefore always change together.
- Each new item version MUST have a new item key. An item key exists only on the device that generated it.
- `epoch` starts at 1 and grows by 1 with every new vault key. Only the vault key with the highest epoch is current. An app MUST NOT seal anything with an older one.
- A new vault key MUST come from `random(32)`. It MUST NOT be derived from another key.
- An app MUST use a key only for the purposes in this document. The sync protocol may also use the device's private keys, with a [label](#labelled-values) of its own. A pairing signing seed signs only values whose label starts with `seirei-pass/extension/v1/`.

One account key per device is a proposal, and it is open as [F2](#open-questions-for-guilherme). The threat model asks in TM1 what a revocation must rotate. If all devices shared one account key, a revoked device could use it to open every later vault key that the server gives it. Here, no other device's files or messages depend on a key that the revoked device holds, so a new vault key is enough.

## Sealed boxes

Every encrypted value, except the vault key in a key package, is a sealed box. A sealed box derives a new AES-256-GCM key and nonce for each encryption, and it commits to the key.

```text
Seal(key, purpose, aad, plaintext):
    seal_salt  = random(32)
    prk        = HKDF-Extract(salt = seal_salt, ikm = key)
    okm        = HKDF-Expand(prk, "seirei-pass/v1/seal-key" || 0x00 || purpose, 44)
    commitment = HKDF-Expand(prk, "seirei-pass/v1/seal-commit" || 0x00 || purpose, 32)
    ciphertext = AES-256-GCM-Encrypt(key = okm[0..32], nonce = okm[32..44], aad, plaintext)
    return seal_salt || commitment || ciphertext
```

`purpose` is a `u16`. `ciphertext` includes the 16-byte tag at its end. A sealed box is 80 bytes longer than its plaintext, so a sealed 32-byte key is 112 bytes long.

To open a sealed box, the app follows these steps:

1. If the box is shorter than 80 bytes, fail with `E_TRUNCATED`.
2. Derive `prk`, `okm`, and `commitment` from the stored `seal_salt`.
3. Compare the commitment in constant time. If it differs, fail with `E_COMMITMENT`.
4. Decrypt with the same `aad`. If the tag does not match, fail with `E_AUTH`.

Before the app derives an unlock key, it MUST compute `secret_key_id` and compare it with the one in the keyset. If they differ, the Secret Key is wrong, and the result is `E_SECRET_KEY`. After that check, `E_COMMITMENT` means that the master password is wrong. `E_AUTH` means that the file is damaged or was changed.

These rules cover the nonce:

- `seal_salt` MUST be new for every call. An app MUST NOT reuse a sealed box's salt, even to write the same plaintext again.
- An interface that accepts a caller's `seal_salt` MUST exist only in test builds.
- Two calls repeat an AES-GCM key and nonce only if two 256-bit random salts are equal under the same key. The format therefore sets no limit on the number of encryptions per key.

| Purpose | Key | Plaintext | Associated data |
| --- | --- | --- | --- |
| 1 | Unlock key | Account key | Keyset bytes `[0..86]` |
| 2 | Account key | Vault key | Vault key bytes `[0..60]` |
| 3 | Vault key | Item key | Item bytes `[0..64]` |
| 4 | Item key | Item version | Item bytes `[0..60]` |
| 5 | Account key | Device private keys | Device key bytes `[0..136]` |
| 6 | Account key | Sync state | Sync state bytes `[0..60]` |
| 7 | Account key | Manifest | Manifest bytes `[0..52]` |
| 8 | Vault key | Change set | See [Sealed change set](#sealed-change-set) |
| 9 | Account key | Backup key | Backup bytes `[0..230]` |
| 10 | Backup key | One chunk of backup content | See [Backup files](#backup-files) |
| 11 | Account key | Sync record | Sync record bytes `[0..76]` |
| 15 | Account key | Pairing | Pairing bytes `[0..60]` |

Purposes 12 to 14 and 16 to 18 are [reserved](#reserved-numbers).

For purposes 1 to 7, 9, 11, and 15, the associated data starts at the object header. It therefore binds the format version, the object type, and every ID, key ID, and length that comes before the sealed box.

### Padding

The length of encrypted data reveals the length of its content. Item versions and change sets are padded before they are sealed:

```text
Pad(content, sizes):
    size = the smallest value in sizes that is at least 4 + length(content)
    return u32(length(content)) || content || zero bytes up to size
```

For an item on disk, `sizes` holds the powers of two from 512 to 262,144.

A decoder MUST fail with `E_PADDING` in each of these cases:

- The plaintext length is not in `sizes`.
- The stored length does not fit in the plaintext.
- A smaller size would have been enough.
- A padding byte is not zero.

## Item version

An item version is one complete, saved state of an item. The same bytes are sealed on disk and inside a change set.

| Field | Type | Rule |
| --- | --- | --- |
| `item_id` | `id` | |
| `change_id` | `id` | New for every version |
| `wall` | `u64` | At most 281474976710655 (2^48 - 1) |
| `counter` | `u16` | |
| `parents` | `list<id>` | Sorted. The versions that this one replaces. Never contains `change_id`. |
| `state` | `u8` | 1 is active, 2 is deleted, 3 is omitted |
| `item_type` | `u16` | Not 0 |
| `created_at` | `time` | |
| `title` | `str` | |
| `tags` | `list<str>` | Sorted by the UTF-8 bytes |
| `fields` | `list<Field>` | In display order |

`Field` has these fields:

| Field | Type | Rule |
| --- | --- | --- |
| `kind` | `u16` | Not 0 |
| `label` | `str` | |
| `value` | `bytes` | Its content depends on `kind` |

The [sync protocol](sync-protocol.md) defines how a device sets `wall` and `counter`, and how versions merge. An app MUST fill these fields even when sync is off, so that the person can turn sync on later.

A deleted or omitted version MUST have an empty `title`, no `tags`, and no `fields`. Anything else is `E_VALUE`. The sync protocol defines when a device writes an omitted version.

An `item_id` belongs to one vault. To move an item, the app creates a new item in the other vault and deletes the old one in the same commit.

### Item type numbers

| Registry | Number | Meaning |
| --- | --- | --- |
| `item_type` | 1 | Generic item |
| `item_type` | 2 | Vault settings. `item_id` MUST equal the `vault_id`, and `title` is the vault's name. |
| `item_type` | 3 | Device name. `item_id` MUST equal the first 16 bytes of the `device_id`, and `title` is the name. |
| Field `kind` | 1 | Text that the app may show. `value` MUST be well-formed UTF-8. |
| Field `kind` | 2 | Text that the app hides by default. `value` MUST be well-formed UTF-8. |
| Field `kind` | 3 | Website of a login. `value` MUST be exactly one encoded [`Website`](#website). |

An item version does not hold its `vault_id`, so its decoder cannot check types 2 and 3. The caller MUST check the `item_id` of type 2, and a mismatch is `E_CONTEXT`. The app MUST ignore a version of type 3 that matches no device that it knows.

More numbers depend on question P5 of the [project goals](../project-goals.md#product). A new number does not need a new format version. A decoder MUST accept an `item_type` or a `kind` that it does not know, and it MUST keep the bytes. An app MUST treat such an item as read-only, except that it may delete the item.

### Website

The `value` of a field of kind 3 holds these fields, and nothing else:

| Field | Type | Rule |
| --- | --- | --- |
| `origin` | `str` | A canonical origin, 1 to 300 bytes |
| `mode` | `u8` | 1 is exact host, 2 is same site, 3 is never |

The [browser extension](browser-extension.md#websites) says which pages each mode matches. A new website has the mode 2, unless the person chooses another one.

An origin is canonical if its scheme is `https` or `http` and it is byte for byte the serialized origin that the [URL standard](https://url.spec.whatwg.org/#concept-url-origin) gives for that text. It therefore has no path, not even a `/` at the end, no username, no uppercase letter, and no port that is the default of its scheme. An international name is in its `xn--` form. A decoder does not check that an `xn--` label decodes. There is no further rule, so an origin that DNS could never resolve, such as `https://a_b.test` or one with port 0, is canonical too.

A decoder checks the `value` when it reads it, like the UTF-8 of kinds 1 and 2. It follows the [decoder rules](#decoder-rules) and treats the `value` as the whole input:

| Defect | Error |
| --- | --- |
| The length of `origin` is 0 or above 300 | `E_LIMIT` |
| `value` ends before a field does, also if it is empty | `E_TRUNCATED` |
| `origin` is not well-formed UTF-8 | `E_UTF8` |
| `origin` is not canonical, or has another scheme | `E_VALUE` |
| `mode` is not 1, 2, or 3 | `E_VALUE` |
| Bytes remain after `mode` | `E_TRAILING` |

The checks of `origin` come before the check of `mode`. An encoder MUST refuse the same values with the same errors.

These rules apply to the field as a whole:

- The `label` is text for the person. An app MUST NOT read a website from a label, a title, or a field of kind 1 or 2.
- An item can have several websites, in display order. Two of them can have the same origin. Each one counts on its own.
- Whether an origin is canonical MUST NOT depend on the Public Suffix List. A new list would otherwise make a saved item unreadable.

## Values for sync

The [sync protocol](sync-protocol.md) puts these two values in its operations. It decides when to create them and who may read them.

### Sealed change set

```text
aad     = enc("seirei-pass/v1/change-set", vault_id: id, epoch: u32, author_device_id: bytes[32])
content = list<ItemVersion>, in the order in which the author made them
payload = Seal(vault key of epoch, purpose = 8, aad, Pad(content, sizes))
```

`sizes` holds the payload sizes that the sync protocol allows, each less the 80 bytes that a sealed box adds.

A payload whose length is not one of the allowed sizes is `E_LIMIT`. The app checks this before it opens the sealed box.

The associated data does not cover the position in the log. A client can therefore sign the same payload again after another device wrote first. The signature on the operation covers the position.

### Key package

A key package gives one vault key to one device. It uses HPKE in base mode with DHKEM(X25519, HKDF-SHA256) (`0x0020`), HKDF-SHA256 (`0x0001`), and AES-256-GCM (`0x0002`).

```text
vault_key_id = SHA-256(enc("seirei-pass/v1/vault-key-id", vault_id: id, epoch: u32, vault_key: bytes[32]))
info = enc("seirei-pass/v1/key-package", vault_id: id, epoch: u32,
           recipient_device_id: bytes[32], vault_key_id: bytes[32])
(encapsulated_key, ciphertext) = SealBase(recipient agreement public key, info, aad = "", vault key)
```

A key package is 144 bytes long.

| Offset | Field | Type |
| --- | --- | --- |
| 0 | `recipient_device_id` | `bytes[32]` |
| 32 | `vault_key_id` | `bytes[32]` |
| 64 | `encapsulated_key` | `bytes[32]` |
| 96 | `ciphertext` | `bytes[48]` |

`vault_key_id` shows whether every device received the same key. It does not reveal the key, because the key is random.

- Each key package MUST use a new ephemeral key pair, even for the same recipient.
- Base mode does not prove who made the package. A device MUST NOT open a key package before it has verified the signed operation that contains it.
- `vault_id` and `epoch` come from that operation. All key packages for one vault and epoch MUST have the same `vault_key_id`, in every operation. The first value in the order of the log is the right one. A later package with another value is a bad package, and opening it is `E_CONTEXT`. The operation that holds it stays valid.

To open a key package, a device follows these steps:

1. Compare `recipient_device_id` with its own `device_id`. If they differ, fail with `E_CONTEXT`.
2. Run HPKE. An all-zero X25519 result, or a tag that does not match, is `E_AUTH`.
3. Compute `vault_key_id` from the opened key. If it differs from the one in the package, fail with `E_CONTEXT`.

A failure in step 2 or 3 means that the author of the operation made a bad package. The app then has no usable vault key for that epoch, and the sync protocol says what it does. The app MUST NOT blame the author of a later change set for it.

### Starting to sync

The log of a vault starts at epoch 1. If a vault does not sync yet and its epoch is higher than 1, the app MUST first move its content to a new `vault_id`, with a new vault key and epoch 1. It does this in one commit. Items keep their `item_id` and `change_id`, except that the vault settings item gets the new `vault_id` as its `item_id`.

If the person turns sync off for a vault, [other rules](sync-protocol.md#replace-a-log) apply if the vault has a sync warning, if this device was revoked, or if its log replaced another one. The vault then keeps a log and a sync state on this device. In every other case, the person MUST resolve every conflict first. The app then moves the vault to a new `vault_id` in the same way and drops its sync state and sync records. The old `vault_id` stays bound to its log, so it cannot start a second one.

### How this format meets the sync protocol's requirements

The sync protocol lists its [requirements on the vault format](sync-protocol.md#requirements-on-the-vault-format).

| Requirement | Where this document meets it |
| --- | --- |
| VF-1 | [Encoding](#encoding) gives each value one encoding, and the [decoder rules](#decoder-rules) reject all others. |
| VF-2 | [Labelled values](#labelled-values) puts a label before every signed or hashed structure. |
| VF-3 | A [key package](#key-package) binds the vault ID, the epoch, and the recipient's device ID. |
| VF-4 | Vault keys are random and reach a device only in a key package. No [account key](#key-hierarchy) is shared. |
| VF-5 | The associated data of a [sealed change set](#sealed-change-set) holds the vault ID, the epoch, and the author's device ID, and nothing about the log. |
| VF-6 | One [commit](#commit-protocol) changes items, sync state, and sync records together. |
| VF-7 | A [backup file](#backup-files) needs both secrets, and every byte of it is authenticated. |
| VF-8 | A backup file holds only item versions and the keyset. [Restoring a backup](#restoring-a-backup) creates new vaults and new keys. |
| VF-9 | [Checking the master password](#checking-the-master-password) |

## Files

| Type | Object | Contents |
| --- | --- | --- |
| 1 | Keyset | The account key |
| 2 | Vault key | One vault key |
| 3 | Item | One item version |
| 4 | Device key | The device's private keys |
| 5 | Sync state | What the sync protocol remembers about one vault, apart from its records |
| 6 | Manifest | The list of all objects |
| 7 | Head | The current manifest and keyset |
| 8 | Secret Key file | The Secret Key |
| 9 | Backup file | A copy of the vaults. See [Backup files](#backup-files). |
| 10 | Sync record | One entry that the sync protocol stores, such as a notice, a log entry, or a payload in the outbox |
| 14 | Pairing | The keys of one [browser extension pairing](browser-extension.md#pairing) |

An app MUST NOT send any of these objects to a sync server. Type 9 is the only one that belongs outside the account directory.

`account_id` names the account on this device. Another device of the same person has another `account_id`.

### Reserved numbers

These numbers belong to objects that this document does not define yet. Nothing else may use them. The owner of each row defines the object.

| Object type | Purpose | Key | Object | Owner |
| --- | --- | --- | --- | --- |
| 11 | 12, for the content | Scope key | Bundle | [VA-3 to VA-5](agent-access.md#vault-format) |
| 12 | None, because it uses HPKE | | Use record | [VA-5](agent-access.md#vault-format) |
| 13 | 14 | Account key | Use log segment | [VA-6](agent-access.md#vault-format) |
| 15 | 16 | Account key | Exposed versions | [VA-6](agent-access.md#vault-format) |
| 16 | 17 | Account key | Limits of the browser extension | [XV-9](browser-extension.md#vault-format) |
| 17 | 18 | Account key | Websites without save offers | [XV-10](browser-extension.md#vault-format) |
| None, because it is part of an operation | 13 | Vault key | Agent details | [VA-3](agent-access.md#vault-format) |

### Type 1: Keyset

This object is 198 bytes long.

| Offset | Field | Type |
| --- | --- | --- |
| 0 | Header, type 1 | `bytes[8]` |
| 8 | `account_id` | `id` |
| 24 | `account_key_id` | `id` |
| 40 | `secret_key_id` | `id` |
| 56 | `kdf_params` | `KdfParams` |
| 86 | `sealed_account_key` | `bytes[112]` |

### Type 2: Vault key

This object is 172 bytes long.

| Offset | Field | Type |
| --- | --- | --- |
| 0 | Header, type 2 | `bytes[8]` |
| 8 | `account_id` | `id` |
| 24 | `vault_id` | `id` |
| 40 | `epoch` | `u32`, not 0 |
| 44 | `account_key_id` | `id` |
| 60 | `sealed_vault_key` | `bytes[112]` |

### Type 3: Item

| Offset | Field | Type |
| --- | --- | --- |
| 0 | Header, type 3 | `bytes[8]` |
| 8 | `vault_id` | `id` |
| 24 | `item_id` | `id` |
| 40 | `change_id` | `id` |
| 56 | `sealed_length` | `u32` |
| 60 | `epoch` | `u32`, not 0 |
| 64 | `sealed_item_key` | `bytes[112]` |
| 176 | `sealed_version` | `bytes[sealed_length]` |

The plaintext of `sealed_version` is `Pad(ItemVersion, sizes)`. `sealed_length` MUST be one of the padded sizes plus 80. Any other value is `E_LIMIT`. The `item_id` and the `change_id` inside MUST equal the ones outside. Otherwise the result is `E_CONTEXT`.

The associated data of `sealed_version` stops before `epoch`. A vault key rotation can therefore seal the item key again without touching the content.

### Type 4: Device key

This object is 280 bytes long.

| Offset | Field | Type |
| --- | --- | --- |
| 0 | Header, type 4 | `bytes[8]` |
| 8 | `account_id` | `id` |
| 24 | `device_id` | `bytes[32]` |
| 56 | `signing_public_key` | `bytes[32]` |
| 88 | `agreement_public_key` | `bytes[32]` |
| 120 | `account_key_id` | `id` |
| 136 | `sealed_private_keys` | `bytes[144]` |

The plaintext is the Ed25519 seed followed by the X25519 private key. After the app opens it, the app MUST derive both public keys and the `device_id` again. If one differs, it MUST fail with `E_KEY_PAIR`.

### Type 5: Sync state

| Offset | Field | Type |
| --- | --- | --- |
| 0 | Header, type 5 | `bytes[8]` |
| 8 | `account_id` | `id` |
| 24 | `vault_id` | `id` |
| 40 | `account_key_id` | `id` |
| 56 | `sealed_length` | `u32` |
| 60 | `sealed_state` | `bytes[sealed_length]` |

The [sync protocol](sync-protocol.md) defines what the plaintext holds. It uses the [encoding](#encoding) of this document. Every save writes the whole sync state again, so large or numerous entries belong in [sync records](#type-10-sync-record).

### Type 6: Manifest

The manifest lists every object that makes up the account.

| Offset | Field | Type |
| --- | --- | --- |
| 0 | Header, type 6 | `bytes[8]` |
| 8 | `account_id` | `id` |
| 24 | `sequence` | `u64`, not 0 |
| 32 | `account_key_id` | `id` |
| 48 | `sealed_length` | `u32` |
| 52 | `sealed_manifest` | `bytes[sealed_length]` |

The plaintext is `ManifestContent`, without padding:

| Field | Type | Meaning |
| --- | --- | --- |
| `keyset_hash` | `bytes[32]` | The current keyset |
| `device_key_hash` | `bytes[32]` | This device's keys |
| `vaults` | `list<VaultEntry>` | Sorted by `vault_id` |
| `keys` | `list<VaultKeyEntry>` | Sorted by `vault_id \|\| epoch` |
| `items` | `list<ItemEntry>` | Sorted by `vault_id \|\| item_id \|\| change_id` |
| `sync_records` | `list<SyncRecordEntry>` | Sorted by `vault_id \|\| record_id` |
| `pairings` | `list<PairingEntry>` | Sorted by `pairing_id` |
| `use_log_segments` | `list<UseLogSegmentEntry>` | Sorted by `vault_id \|\| agent_id \|\| first_position` |
| `exposed_versions` | `list<ExposedVersionsEntry>` | Sorted by `vault_id \|\| agent_id \|\| part` |
| `extension_limits_hash` | `bytes[32]` | The [limits](browser-extension.md#change-the-limits) of the browser extension. 32 zero bytes mean that the account uses the defaults. |
| `extension_never_sites_hash` | `bytes[32]` | The [websites without save offers](browser-extension.md#websites-without-save-offers). 32 zero bytes mean that the list is empty. |

| Structure | Fields in order |
| --- | --- |
| `VaultEntry` | `vault_id: id`, `epoch: u32` (not 0), `sync_state_hash: bytes[32]` |
| `VaultKeyEntry` | `vault_id: id`, `epoch: u32` (not 0), `hash: bytes[32]` |
| `ItemEntry` | `vault_id: id`, `item_id: id`, `change_id: id`, `hash: bytes[32]` |
| `SyncRecordEntry` | `vault_id: id`, `record_id: id`, `hash: bytes[32]` |
| `PairingEntry` | `pairing_id: id`, `hash: bytes[32]` |
| `UseLogSegmentEntry` | `vault_id: id`, `agent_id: bytes[32]`, `first_position: u64` (not 0), `hash: bytes[32]` |
| `ExposedVersionsEntry` | `vault_id: id`, `agent_id: bytes[32]`, `part: u32` (not 0), `hash: bytes[32]` |

A hash is the SHA-256 of the complete bytes of the object. A `sync_state_hash` of 32 zero bytes means that the vault does not sync. These rules hold for every manifest, and a violation is `E_CONTEXT`. A rule that the content of the manifest alone can break makes the manifest damaged. A rule about a referenced object makes that object damaged. [Opening an account](#opening-an-account) says what the app does in each case.

- Each `vault_id` in `keys`, `items`, and `sync_records` has an entry in `vaults`. A vault with sync records has a sync state.
- The `epoch` in a `VaultEntry` is the highest epoch in `keys` for that vault, and it is not missing from `keys`.
- Each referenced object has the account, vault, epoch, item, version, record, and pairing that its entry names. An object of another type is `E_TYPE`, because its decoder finds that first.
- The `epoch` in each item is the one in the `VaultEntry`.
- Each `account_key_id` is the one in the keyset.
- The Secret Key file has the `account_id` and the `secret_key_id` that the keyset names.

An item has more than one entry only while it is in conflict. If a vault does not sync, each item MUST have exactly one entry.

An entry in `use_log_segments` or `exposed_versions` can name a vault that is not in `vaults`. This is not an error. A vault can get a new `vault_id` or go away, and the record of what an agent could read there has to stay.

#### Fields without an object yet

Nobody has defined the objects behind `use_log_segments`, `exposed_versions`, `extension_limits_hash`, and `extension_never_sites_hash`. [Reserved numbers](#reserved-numbers) says who will. The fields exist now so that the bytes of the manifest change only once. Until an app implements the object of a field, these rules apply:

- The app MUST write an empty list or 32 zero bytes, and it MUST keep that value in every save.
- The app MUST decode the field and apply every rule of this section to it.
- If the field is not empty, a newer app wrote it, and this app cannot check the object. The manifest itself is valid, so the refusal belongs to [opening the account](#opening-an-account) and not to the decoder. The app MUST NOT open the account, not even as read-only. It MUST tell the person to update the app, as for `E_VERSION`. It MUST NOT write or delete any file, except that it makes the empty [lock file](#layout) if that is missing. It needs the lock before it can read the manifest.

The app refuses the account, because every other answer hides something. If it ignored the limits, a compromised extension would get more than the person allowed. If it dropped an entry, the next save would delete the object.

#### Manifests of the earlier draft

Before [issue #57](https://github.com/seirei-app/seirei-pass/issues/57), `ManifestContent` ended after `sync_records`, and its smallest size was 80 bytes. An app MUST also open a manifest whose content ends exactly there, and it MUST read the missing fields as empty. The smallest `sealed_length` that a reader accepts is therefore 160. Content that ends later, but before the end of the last field, is `E_TRUNCATED`.

An app MUST NOT write the earlier form. The first commit that changes such an account writes the complete one. Opening the account, and a save without an edit, do not write a manifest. This exception ends when version 1 is final.

### Type 7: Head

A save replaces only this file. It is 128 bytes long.

| Offset | Field | Type |
| --- | --- | --- |
| 0 | Header, type 7 | `bytes[8]` |
| 8 | `account_id` | `id` |
| 24 | `sequence` | `u64`, not 0 |
| 32 | `keyset_hash` | `bytes[32]` |
| 64 | `manifest_hash` | `bytes[32]` |
| 96 | `checksum` | `bytes[32]`, the SHA-256 of bytes `[0..96]` |

A wrong `checksum` is `E_CHECKSUM`. This is a rule between fields, so a decoder checks it after the trailing bytes. The checksum detects damage. It does not detect an attacker, who can compute a new one. After unlock, the manifest's `account_id`, `sequence`, and `keyset_hash` MUST equal the values in the head. A mismatch is `E_CONTEXT`.

### Type 8: Secret Key file

This file is 60 bytes long. It is not encrypted.

| Offset | Field | Type |
| --- | --- | --- |
| 0 | Header, type 8 | `bytes[8]` |
| 8 | `account_id` | `id` |
| 24 | `secret_key_id` | `id` |
| 40 | `secret_key` | `bytes[16]` |
| 56 | `check` | `bytes[4]`, as in the [Secret Key text](#secret-key) |

A wrong `check` or a `secret_key_id` that does not match `secret_key` is `E_CHECKSUM`. A decoder checks both after the trailing bytes.

Type 9 is described under [Backup files](#backup-files).

### Type 10: Sync record

| Offset | Field | Type |
| --- | --- | --- |
| 0 | Header, type 10 | `bytes[8]` |
| 8 | `account_id` | `id` |
| 24 | `vault_id` | `id` |
| 40 | `record_id` | `id` |
| 56 | `account_key_id` | `id` |
| 72 | `sealed_length` | `u32` |
| 76 | `sealed_record` | `bytes[sealed_length]` |

The [sync protocol](sync-protocol.md) defines the plaintext and says when to add and remove a record.

### Type 14: Pairing

One [pairing](browser-extension.md#pairing) of this account with the extension in one browser profile.

| Offset | Field | Type |
| --- | --- | --- |
| 0 | Header, type 14 | `bytes[8]` |
| 8 | `account_id` | `id` |
| 24 | `pairing_id` | `id` |
| 40 | `account_key_id` | `id` |
| 56 | `sealed_length` | `u32` |
| 60 | `sealed_pairing` | `bytes[sealed_length]` |

The plaintext is `PairingContent`, without padding:

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | `str` | 1 to 256 bytes, for the person |
| `extension_key` | `bytes[32]` | The Ed25519 public key of the extension |
| `signing_seed` | `bytes[32]` | The Ed25519 seed of the app for this pairing |
| `created_at` | `time` | When the person confirmed the pairing |

- `sealed_length` is 157 to 412, which is the content and the 80 bytes that a sealed box adds. Any other value is `E_LIMIT`.
- `extension_key` MUST pass the [key check](sync-protocol.md#key-check). Otherwise it is `E_VALUE`. A decoder checks this when it reads the field.
- The app sends the public key of `signing_seed` to the extension, which stores it as `app_key`. The object does not hold it, because the app can derive it.
- An encoder MUST refuse the same values with the same errors.
- Each pairing has its own `signing_seed`. An app MUST NOT use one for two pairings. A reader does not check this.
- The length of the file shows the length of the name. We accept this, because the name says only which browser it is.

A pairing belongs to one account on one device:

- It never syncs, and the sync protocol has no message for it. A newly enrolled device has no pairing.
- It is not in a [backup file](#backup-files), so a restored account has none.
- A [key change](#key-changes) that writes a new account key seals every pairing again. The pairing keeps its content and its `pairing_id`, so the person does not connect the browser again.
- An app that restores a [copy of the account directory](#opening-an-account) on another computer deletes every pairing.

#### Blocked pairings

A commit can end without a clear result. If the app then reports that a pairing failed, and the disk does not accept another commit, the next open would find the pairing and use it. The same happens if the person removes a pairing and the commit of the removal fails. A **block file** prevents both. Its path is `objects/blocked-<pairing_id>`.

Two rules carry the design. Memory does not survive a lock, so each doubt about a pairing has to be visible on the disk:

1. **A manifest leaves out a pairing only after its block file is on stable storage.** As long as a removal is in doubt, every new manifest still names the pairing. A pairing that an open does not find can therefore never sign again, whichever head a power loss brings back.
2. **An open flushes before it reads.** What it then finds cannot be taken back by a power loss. If the flush fails, the open is sure of no pairing.

These rules follow from them or complete them:

- **A pairing MUST NOT sign before its save has finished.** This also holds in the session that added it, so a new pairing does not sign before its first commit, or after a commit without a clear result.
- **A blocked pairing MUST NOT sign.** While anything has the name of its block file, the app MUST NOT use the pairing, whatever the file contains, and also if it is not a regular file. If the app cannot tell whether the file exists, the pairing counts as missing, which is `E_HASH`.
- **A new pairing starts blocked.** The app makes the block file in step 2 of the [commit protocol](#commit-protocol), so it is on stable storage before a head can reach the pairing. After step 7, the app deletes the block file and flushes `objects/`. Only then does it report success. If this last part fails for a pairing, its save has not finished, and the next save tries it again. Each new pairing stands for itself: one block file that stays MUST NOT stop the other new pairings, the deletion in step 9, or later commits. If the app cannot make the block file of a new pairing in step 2, the whole commit fails before step 6, with every other edit in it. Nothing is lost, because the old state stands and the edits stay in memory. The app removes the new pairing and saves again.
- **A removal blocks first.** The app makes the block file and flushes `objects/` before it tells the person that the pairing is removed. This also works in a read-only account. A pairing that is still blocked from its own commit needs no second write. If the app cannot make the file, it MUST say that the removal is not confirmed and that the pairing can come back. Unlike the first block file of a new pairing, this failure MUST NOT stop a later commit. By rule 1, that commit still names the pairing, and the next save tries to make the file again.
- At an open, the app treats a blocked pairing as one that the person removed, and the next commit leaves it out. The block alone is no damage. The app still reads and checks the object, so a missing or damaged one is reported as for any other pairing.
- A block file of a pairing that the manifest does not name is a leftover and not an error. The app deletes it in step 9 if the durable head has no entry for its pairing. It MUST NOT delete one in any other case, except after the commit of a new pairing as above.

A crash between step 7 and the end of a save can therefore leave everything in the new state except a new pairing, which stays blocked. Nobody has told the extension yet that it works, so the person connects the browser again.

#### Results of a pairing

Some results stay unknown, because no write can prove its own failure. The app MUST tell them apart from the certain ones. In each session, a pairing has exactly one of these states:

| State | What the next open finds, also after a power loss | Signs now |
| --- | --- | --- |
| Unsaved | The pairing never signs again, unless a later save in this session finishes. | No |
| Save unconfirmed | Unknown | No |
| Saved | The pairing signs. | Yes |
| Removal unconfirmed | Unknown | No |
| Removed | The pairing never signs again. | No |

- **Save unconfirmed.** The commit is durable, and the app tried to delete the block file. The deletion reported an error, or it worked and the flush of `objects/` failed. A power loss can then bring the file back. If one commit adds several pairings, some can be saved and others in this state.
- **Removal unconfirmed.** The app could not make the block file or flush it. The pairing still counts toward the limit of 16, because the manifest names it.
- **Not in the list.** A pairing that the app neither lists nor reports as damaged is certain too: it never signs again. A damaged one can become readable again, so the app MUST also let the person remove it.
- **After an open.** If the flush in step 1 of [opening](#opening-an-account) fails, a block file that the app finds can still disappear, and one that it does not find can come back. Every pairing is then in one of the two unconfirmed states. After a later flush that works, the app looks for the block files again, and what it then finds is certain. It MUST NOT delete anything for that.
- The app MUST report a new pairing as working only if it is saved, and as failed only if it is removed. It MUST report an unconfirmed state as unknown. Another save or removal that works ends this state.
- A read-only account has no commit, and the app MUST NOT try to delete a file there. It can repeat the flush, and it can remove a pairing.

A block file is empty, and the app does not read it. It has no protection against someone who can write to the account directory. Such a person can also put back an [old copy](../threat-model.md#devices) of the account (T20).

## Recovery

Guilherme chose two recovery aids for the first version: a mandatory Emergency Kit and periodic encrypted backup files. The first version has no recovery through a server, email, security questions, or a secret shared among other people. The app MUST tell the person before setup ends that nobody can recover a forgotten master password.

| Lost | What still works |
| --- | --- |
| One device | Another enrolled device, or the newest backup with the kit and the master password |
| Every device | The newest backup with the kit and the master password |
| The kit | Any unlocked device can make a new one |
| The kit and every device | Nothing |
| The master password | Nothing, except a device that is still unlocked. It can copy the items to a new account with a new password. |

### Emergency Kit

The Emergency Kit is a printable PDF. The app creates it on the device, without a network connection. It MUST contain all of these parts:

- The [Secret Key text](#secret-key), in a font that shows the difference between similar characters.
- A QR code of the same text.
- The kit ID, which is the first 8 hexadecimal digits of `secret_key_id`. Each backup names the same ID, so the person can tell which kit opens it.
- The date on which the app made the kit.
- An empty space for the master password, which the person fills in by hand.
- Instructions: how to add a device, how to restore a backup, to keep the kit offline and away from the backups, and that a forgotten master password cannot be recovered.

These rules cover the QR code:

- Its content MUST be exactly the 43 characters of the Secret Key text, in alphanumeric mode, as one QR Code Model 2 symbol ([ISO/IEC 18004](https://www.iso.org/standard/83389.html)). It MUST NOT be a URL, because a phone could open it and send the secret to a website.
- The error correction level MUST be Q or H. At level Q, the text fits in version 3, which is 29 by 29 modules.
- An app that scans the code MUST read its content with the steps for a typed Secret Key.

These rules cover the setup of the first device:

1. The app shows the kit, and the person prints it or saves it.
2. The app hides the Secret Key.
3. The app asks for two of the eight groups of the Secret Key, chosen at random. A wrong answer goes back to step 1.
4. The app makes the first [commit](#commit-protocol) of the account and finishes setup. Before this step, the account does not exist on disk, and the app MUST NOT let the person save an item.

A Secret Key change follows the same steps, and step 4 is then the commit of the change.

The kit is not encrypted, so these rules limit its copies:

- The app MUST NOT write the master password into the kit.
- The app MUST NOT keep a copy of the PDF, and it MUST delete any temporary file that it made. It MUST tell the person that a printer or its queue can keep a copy.
- The app MUST NOT save the kit in the backup folder or in the account directory.
- The document properties and the file name MUST NOT contain any part of the Secret Key. They MAY contain the kit ID.

### Backup files

A backup file is one file that holds the active items of every vault, except as listed below. The person chooses a folder, which may be on another drive or in a cloud service. The app writes backups there without asking for the master password, because the file holds the current keyset and the unlocked app has the account key.

| Offset | Field | Type |
| --- | --- | --- |
| 0 | Header, type 9 | `bytes[8]` |
| 8 | `backup_id` | `id` |
| 24 | `created_at` | `time` |
| 32 | `keyset` | `bytes[198]`, a copy of the complete [keyset](#type-1-keyset) |
| 230 | `sealed_backup_key` | `bytes[112]` |
| 342 | `chunks` | The sealed chunks, up to the end of the file |

The content is one byte stream:

```text
content = list<VaultId> || list<BackupItem>
stream  = u64(length(content)) || content || zero bytes up to the next multiple of 65,536
```

| Structure | Encoding | Rule |
| --- | --- | --- |
| `VaultId` | `id` | Sorted |
| `BackupItem` | `vault_id: id`, then one [item version](#item-version) | Sorted by `vault_id \|\| item_id \|\| change_id`. The `vault_id` is in the first list, and `state` is 1. |

The stream is cut into chunks of 1,048,576 bytes. The last chunk holds the rest, from 65,536 to 1,048,576 bytes. Each chunk is a sealed box with purpose 10, the backup key, and this associated data:

```text
aad = enc("seirei-pass/v1/backup-chunk", backup_id: id, index: u32, last: u8)
```

`index` counts from 0. `last` is 1 for the last chunk and 0 for the others. A file that lost chunks at its end, or whose chunks changed places, therefore fails with `E_AUTH`. The file length gives the length of the last chunk. A file length that these rules do not allow is `E_TRUNCATED`. Wrong padding, or a content length that does not fit the stream, is `E_PADDING`. A `vault_id` that is not in the first list is `E_CONTEXT`. A `state` other than 1, or `item_type` 3, is `E_VALUE`.

A backup leaves out these things:

- The Secret Key. The app MUST NOT write it to the backup folder.
- Vault keys, device private keys, and sync state. Someone who opens a backup cannot read later sync data or act as a device.
- [Pairings](#type-14-pairing). Someone who opens a backup cannot act as the app toward a browser.
- Deleted versions, and items of type 3.
- Every [archived vault](sync-protocol.md#the-archive). A backup has no mark for an archive, so a restore would otherwise turn it into an active vault.

The size of the file still shows roughly how much data the person has.

#### Writing a backup

1. Build the file under a temporary name in the folder, and flush it.
2. Rename it to `seirei-pass-<date>-<id>.srpvbackup`. `<date>` is `created_at` in UTC as `YYYYMMDDTHHMMSSZ`, and `<id>` is the first 8 hexadecimal digits of `backup_id`. Flush the folder.
3. Read the file again from the folder, open every chunk with the account key, and compare the content with the account.
4. Only now count the backup as good, and delete old backups.

These rules apply. The numbers in them are proposals, and they are open as [F6](#open-questions-for-guilherme).

- The app MUST ask for a backup folder during setup. While no folder is set, or a change has had no good backup for more than 7 days, the app MUST show a warning.
- While the account is unlocked, the app SHOULD write a backup within 24 hours of a change.
- At each unlock, the app MUST check that the newest good backup is still in the folder and that it holds the current keyset. If not, the app MUST write a new backup.
- The app SHOULD keep the 10 newest good backups. Newest means the greatest `created_at`. A backup whose `created_at` is later than the current time counts as the oldest, so a wrong clock cannot push out newer backups.
- The app MUST NOT delete a backup before a newer one is good. It MUST delete only files that carry its own `account_id` in the keyset.
- A failed backup MUST NOT block a save in the account. The app MUST report the failure.
- The app MUST NOT follow a symbolic link when it writes or deletes a backup.

#### Restoring a backup

1. Read the header and the keyset. Show the date and the kit ID.
2. Ask for the Secret Key and the master password. The person can type the Secret Key or scan the kit.
3. Derive the unlock key from the `account_id` and the KDF parameters in the keyset, and open the keyset and the backup key.
4. Check every chunk and decode the whole content before showing any of it.
5. Import the content in one [commit](#commit-protocol).

These rules apply to the import:

- The person MAY choose which vaults to import. The app MUST import each one as a new vault, with a new `vault_id`, a new vault key, and epoch 1. It MUST NOT overwrite or merge into an existing vault. An old backup therefore cannot roll back newer data.
- Each item version becomes a new item, with a new `item_id`, a new `change_id`, and no `parents`. `wall` and `counter` are set as for a local edit. An item in conflict therefore becomes several items. The vault settings item gets the new `vault_id` as its `item_id`. If it is in conflict, the app keeps only the version with the greatest `wall`, then `counter`, then `change_id`.
- On a device without an account, the app creates a new account with its own `account_id`, account key, and device keys. It MAY use the same master password and Secret Key.
- The app MUST NOT use the keyset or the account key of the backup for anything else.
- The import adds no pairing, and it does not change the pairings that the account already has.

## Device keys

Each device generates one Ed25519 signing key pair and one X25519 agreement key pair when it creates its account.

```text
device_id = SHA-256(enc("seirei-pass/sync/v1/device-id", signing_public_key: bytes[32]))
```

A device signs with pure Ed25519, over a [labelled value](#labelled-values) that the sync protocol defines. An app MUST NOT sign bytes that have no label.

### Signature validation

Every implementation MUST apply the one Ed25519 validation rule in the [sync protocol](sync-protocol.md). It MUST NOT rely on what its library accepts. The two BLOOD providers disagreed in 0.0.28. In 0.0.30, both still accept a signature that the rule rejects.

We gave the same 10 signatures to `crypto.Crypto.ed25519_verify` with each provider of BLOOD 0.0.28, on 2026-12-30, on macOS arm64. In the cases marked "equation holds", the signature satisfies `[S]B = R + [k]A`, the equation without the cofactor.

| Case | `std.crypto` | `crypto.awslc` | Required |
| --- | --- | --- | --- |
| Valid signature | Accepts | Accepts | Accept |
| `S` plus the group order `L` | Rejects | Rejects | Reject |
| Valid key, `R` is the identity, equation holds | **Accepts** | **Accepts** | Reject |
| Valid key, `R` has a small-order part, only the cofactored equation holds | Rejects | Rejects | Reject |
| Key is the identity, equation holds | Rejects | **Accepts** | Reject |
| Key is the identity with the sign bit set | Rejects | Rejects | Reject |
| Key is the identity, encoded with `y = p + 1` | Rejects | Rejects | Reject |
| Key has order 2, equation holds | Rejects | **Accepts** | Reject |
| Key has order 8, equation holds | Rejects | **Accepts** | Reject |
| Key has mixed order, equation holds | Rejects | **Accepts** | Reject |

Bold marks each result that differs from the required one. The source agrees with the measurements:

- In every version since 0.0.28, `std.crypto` [decodes the key](https://github.com/anomalyco/blood/blob/v0.0.30/std/crypto/ed25519.blood#L23) only if it is in the prime-order subgroup and is not the identity. It does not test `R` for small order.
- In 0.0.28, `crypto.awslc` [calls `ED25519_verify`](https://github.com/anomalyco/blood/blob/v0.0.28/pkg/crypto/awslc/crypto_shim.c) from AWS-LC directly. Its [README](https://github.com/anomalyco/blood/blob/v0.0.28/pkg/crypto/awslc/README.md#ed25519-strictness-vs-cryptounaudited) tells callers to validate the public key first.
- Since 0.0.29, `crypto.awslc` [validates the key](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/crypto/awslc/README.md#ed25519-strictness-vs-cryptounaudited) with `std.crypto.ed25519_public_key_valid` before that call.

On 2026-12-31, on Linux x86_64, we also ran the vectors in [`ed25519-verify.json`](test-vectors/ed25519-verify.json) through both providers. In 0.0.29, the two agree on every case, and the only wrong result is `ed-06-1`, where `R` is the identity. [R-014](../empirical-research.md#r-014-does-blood-0029-change-what-the-vault-core-relies-on) has the numbers. On 2027-01-01, 0.0.30 gave [the same result for every case](../empirical-research.md#r-017-does-blood-0030-change-the-cryptography-the-vault-format-or-the-wiping).

With either provider, the app MUST reject `R = 01 00...00` itself. It MUST also check that the key is canonical, is in the prime-order subgroup, and is not the identity. Since 0.0.29, `std.crypto.ed25519_public_key_valid` exposes that key check alone.

The vault core does both in [`vault/crypto.blood`](../../vault/crypto.blood). `ed25519_key_valid` is the key check, for a key that enters the log. `ed25519_verify` runs the complete rule, whatever the provider checks. The tests also run it with a provider that accepts every signature, so that they fail if one of our own checks is missing.

JavaScript runtimes disagree too. With the identity as the key, `R` as the identity, and `S = 0`, WebCrypto in Node.js 26.8.1 rejects the canonical key encoding, and Deno 2.7.14 and Bun 1.4.2 accept it. Bun also accepts the two other encodings from the table.

## Key changes

Each key change is one [commit](#commit-protocol). A crash leaves the old keys or the new keys, never a mixture.

To seal something again, the app opens it and seals the same plaintext with a new salt.

| Change | New values | Objects written again |
| --- | --- | --- |
| Master password, KDF parameters, or account key | KDF salt, account key, `account_key_id` | Keyset, every vault key, device key, every sync state, every sync record, and every pairing |
| Secret Key | The same, and the Secret Key and `secret_key_id` | The same, and the Secret Key file |
| Vault key | Vault key, next `epoch` | Vault key, and `epoch` and `sealed_item_key` in every item of the vault |

Whoever defines an object for a [reserved number](#reserved-numbers) under the account key adds it to the first row.

Every change also writes a new manifest and a new head. A change that writes a keyset needs a new unlock key, so the app MUST ask for the master password first and MUST open the current keyset with it.

### Master password, KDF parameters, and Secret Key

- These changes apply to one device. The app MUST remind the person that their other devices still use the old values.
- An old backup or an old copy of the account directory still opens with the old secrets. It reveals the old account key. That key does not open a newer keyset or a newer backup, because every keyset has its own account key.
- An old copy of the account directory also reveals the vault keys of that time. If someone else may know the old secrets and have such a copy, the app MUST also change every vault key.
- After a master password or Secret Key change, the app MUST write a new backup. It MUST tell the person that older backups still need the old secrets, and it MUST offer to delete them after the new backup is good.
- Before the commit of a Secret Key change, the app MUST complete the [Emergency Kit](#emergency-kit) steps. It MUST tell the person to keep the old kit until every device has changed and no old backup is needed, and then to destroy it.
- When the app's defaults for new accounts rise, the app SHOULD write a new keyset with the new parameters at the next unlock.

### Checking the master password

The sync protocol asks for the master password before each device change. An app can check it at any time, without a server, also while the account is unlocked. It derives the unlock key from the typed password and opens the current keyset. Success proves that the password is right. The app MUST wipe the unlock key and the opened copy of the account key after the check.

### Vault key rotation

- A rotation MUST replace `epoch` and `sealed_item_key` in every item of the vault, including deleted ones. It MUST NOT change `change_id` or `sealed_version`.
- A backup holds no vault key, so a rotation does not affect old backups.
- If the vault does not sync, the app MUST remove the old vault key in the same commit.
- If the vault syncs, the sync protocol decides when the rotation takes effect, and it assigns the epoch. The app MUST keep the old vault keys, because the log still holds change sets that need them.
- A device that receives an item version from an older epoch MUST seal its item key with the current vault key.

### Device revocation

The [sync protocol](sync-protocol.md) revokes a device with one `epoch_change` operation. That operation holds the next epoch's vault key in one key package for each remaining member. Each remaining member then performs the vault key rotation above.

- The app MUST rotate the key of every vault that the revoked device could read.
- The revoked device cannot open the new key packages, and it holds no key that protects another device's files. The account keys of the other devices therefore stay valid.
- The revoked device may hold the Secret Key, and its owner may know the master password. Those secrets open the files of another device and every backup file, also backups written after the revocation. If the device was lost or stolen, or if it can reach a backup folder, the app MUST recommend a new master password and a new Secret Key on every remaining device. It MUST also tell the person to remove the device's access to the backup folder.
- If malware ran on a device, the app MUST offer to change the master password, the Secret Key, the account key, and every vault key, after it revokes that device.
- The app MUST tell the person that the revoked device may have kept earlier data, and that they should change important passwords stored in the vault.

## Local storage

### Layout

```text
accounts/<account_id>/
    lock
    head
    secret-keys/<secret_key_id>
    objects/<sha256>
    objects/blocked-<pairing_id>
```

- `<account_id>`, `<secret_key_id>`, `<sha256>`, and `<pairing_id>` are lowercase hexadecimal.
- `objects/` holds types 1 to 6, type 10, and type 14, and the empty [block files](#blocked-pairings). The name of each object is the SHA-256 of its bytes. An app MUST NOT change a file in this directory after it has its final name.
- `head` is a type 7 object. `secret-keys/` holds type 8 objects.
- On macOS and Linux, directories MUST have mode `0700` and files MUST have mode `0600`. On Windows, only the user's account may have access.
- To create an account, the app creates the directories and flushes their parents before the first commit.
- A temporary file is in the directory of its final name. Its own name is `tmp-` and 32 lowercase hexadecimal digits from `random(16)`. An app MUST create it as a new file, so that it never opens a file or a link that is already there.
- `lock` is empty. An app MUST hold an exclusive advisory lock on it while the account is open. If another process holds the lock, the app MUST NOT open the account.
- An app MUST NOT follow a symbolic link inside the account directory.

The platform's data directory that contains `accounts/` is a product decision.

### Commit protocol

A save changes any number of objects: items, vault keys, pairings, sync states, and sync records such as notices and log entries. It becomes visible at one moment, when the new head replaces the old one. "Flush" means that the bytes reach stable storage. On macOS, that needs `F_FULLFSYNC`, because `fsync` alone does not flush the drive's cache. There, the app MAY use `fsync` in steps 2 to 4, because the `F_FULLFSYNC` in step 5 also flushes what `fsync` sent to the drive before it.

1. Encode every new object in memory. Decode each one again, and compare the result with the input.
2. For each new object, write a temporary file in the target directory, flush it, close it, and rename it to its final name. If a file with that name exists and its hash matches, flush it and keep it. Also make and flush the [block file](#blocked-pairings) of each new pairing.
3. Do the same for a new Secret Key file or credential store entry, and then for the new manifest. The manifest's `sequence` is the current value + 1.
4. Flush the directories `objects/` and `secret-keys/`.
5. Write the new head to a temporary file, flush it, and close it.
6. Rename that file over `head`. This step is the commit.
7. Flush the account directory.
8. Delete the block file of each new pairing, and flush `objects/`. Report success.
9. Delete the objects, block files, Secret Key files, and temporary files that the new head does not reach. A file that cannot be deleted MUST NOT stop the deletion of the others. Leave every file whose name does not have one of the forms in the [layout](#layout).

These rules cover errors:

- If a step before step 6 fails, the save failed and the old state stands. The objects that it already wrote are unreachable. The app SHOULD delete them at the start of the next save, also if that save has nothing left to write, and MUST try at the next start.
- If step 6 or step 7 fails, the result is unknown. The app MUST read `head` again and continue from the state that it finds. It MUST NOT report success until a flush succeeds.
- If step 8 fails, the commit stands, but the app MUST NOT report success for the [pairings](#results-of-a-pairing) that still wait. Step 9 runs anyway. The app tries step 8 again with the next save.
- A failure in step 9 is harmless. The app MUST try again with the next save and at the next start. The directory itself shows what is left, so nothing else has to be remembered.
- An app MUST NOT delete a file until the head that makes it unreachable has reached stable storage. Step 9 therefore runs only after step 7 succeeded. A pairing that the person removed in memory stays reachable until then.
- An app MUST NOT skip a flush to be faster.
- These guarantees need a flush for directories. BLOOD 0.0.30 has none on Windows. The app MUST NOT hold real passwords on a platform until it has an equivalent there and a test that proves it.

Step 9 deletes old keysets, but a drive or a backup may still hold them. An app MUST NOT claim that a key change erased the old data.

A filesystem that cannot replace a file with an atomic rename cannot hold an account. An app MUST refuse a location if it knows that the location lacks this property.

### Opening an account

1. Take the lock. Flush `objects/`, `head`, and the account directory before reading any of them. A failure does not stop the open.
2. Read `head`, and check it.
3. Read the keyset that `head` names. Check its hash and its fields.
4. Read the Secret Key file, or the credential store entry, that the keyset names. If it is missing or damaged, ask the person for the Secret Key.
5. Derive the unlock key, and open the keyset.
6. Read and open the manifest. Compare it with the head. Stop if a [field without an object](#fields-without-an-object-yet) is not empty.
7. Read the other objects. Check the hash of each one before decoding it. Look for the [block file](#blocked-pairings) of each pairing.
8. If the flush in step 1 succeeded and no object is missing or damaged, delete unreachable files.

If the person typed the Secret Key and no object is missing or damaged, the app writes the Secret Key file or the credential store entry again after step 8, with steps 2 to 4 of the [commit protocol](#commit-protocol). It does not need a new head, because the keyset already names this Secret Key. A failure does not affect the open account. The app asks for the Secret Key again next time.

The flush in step 1 matters after a crash between steps 6 and 7 of a commit. The new head is then visible but can still disappear in a power loss, and the old head needs its objects. The same is true for a [block file](#blocked-pairings) that was made or deleted without a flush. If the flush fails, the app MUST NOT rely on any block file that it found or missed, so no pairing signs. It makes the file again before it reports a removal, and it repeats the flush before the next commit and before it deletes anything.

If the directory has no `head`, the creation of the account did not finish. The app MUST ask the person before it deletes that directory.

If the app finds a missing or damaged object after step 6, it MUST report the object and open the account as read-only. If a vault key is damaged, the items that it opens are `E_CONTEXT`. A damaged pairing does not stop the other pairings, which keep working in a read-only account. The app MUST NOT delete the entry, replace it with an empty one, or save until the person decides what to do. If `head`, the keyset, or the manifest is damaged, the app MUST stop. It MUST NOT delete any file in that case.

A copy of the account directory also holds the device's private keys. If it is opened on two computers, both act as the same device. An app that restores a copy on another computer MUST generate new device keys, and the person must enroll that device again. It MUST also delete every pairing in the same commit, because the browsers of the first computer trust those keys, and then the block files. The same commit deletes the objects behind `extension_limits_hash` and `extension_never_sites_hash`, once they exist.

## Versions and migration

- A change to any encoding, algorithm, label, limit, or rule in this document needs a new `format_version`. The labels that start with `seirei-pass/v1/` change with it. New `item_type` and field `kind` numbers are the only exception.
- All objects that a head reaches MUST have the same format version as the head. The keyset in a backup MUST have the same version as the backup. Another version is `E_VERSION`.
- An app that finds a newer version MUST NOT write to the account directory. It MUST tell the person to update the app.
- An app MUST NOT write a version older than the one it found.

The first rule applies once version 1 is final. Until then, [version 1 can change](#vault-format-and-key-hierarchy) and keeps its number. The [design principles](../design-principles.md#proof-for-each-change-type) still require that an app opens an account that `main` wrote before the change, so a change to the draft says how. So far there is one such change, the [new fields of the manifest](#manifests-of-the-earlier-draft). An older build of the app cannot open an account after a newer build saved it. It reports a damaged manifest and deletes nothing.

A migration follows these steps:

1. Unlock the account, and check every object. Stop if any object is damaged. If a backup folder is set, write a good backup in the old version.
2. Write a copy of `head` to `head.v<N>`, where `<N>` is the old version. Flush the file and the account directory.
3. Write the whole account in the new version with one [commit](#commit-protocol). Skip the deletion step.
4. Open the new state from disk, and compare all of its content with the old state. If they differ, put the content of `head.v<N>` back as `head` with steps 5 to 7 of the commit protocol, and report the failure.
5. After the person confirms that the new version works, delete `head.v<N>`, flush the account directory, and then delete the old objects.

A migration does not change backup files, because they may be on a drive that is not connected. An app MUST be able to restore a backup of every format version that a release has written. It MUST restore through the import rules, which write the current version. After a migration, the app MUST write a new backup. The kit's text starts with `SP1`, and a new Secret Key encoding needs another prefix.

While `head.v<N>` exists, the app MUST NOT delete any object or Secret Key file. It may no longer hold the key that opens the old manifest, so it cannot tell which files the old version needs. If `head` still has version `<N>` when the app starts, the migration did not commit. The app then deletes `head.v<N>` and continues with the old version. If `head` is newer, the app MUST complete step 4 before step 5, also after a restart.

## Secrets in memory

An app can shorten the time that a secret stays in memory. It cannot prove that no copy remains. Documentation and interface text MUST NOT claim that it can.

An app MUST follow these rules:

- Hold the password, the Secret Key, and every private or symmetric key in the table under [Key hierarchy](#key-hierarchy) in a type that must be wiped and that does not print its content. In BLOOD 0.0.30 that type is `std.crypto.Secret`.
- Wipe `stretched`, `prk`, `okm`, and the unlock key as soon as the next step has used them.
- Hold the titles and the websites of the [index](browser-extension.md#index-of-websites) in such a type too, with every changed copy that a search needs, and every result that holds one. They are not keys, but they show where a person has an account. Wipe an entry when an edit replaces or removes it, and never write the index to the disk, a log, or an error.
- Hold the content of a [pairing](#type-14-pairing) in such a type. Wipe its `signing_seed` as soon as the person removes the pairing or cancels an attempt to pair, also before the commit.
- On lock, wipe every key, every decrypted item, every pairing, and the index, also if it is not complete, and drop the objects that held them.
- Keep the item keys and decrypted secret fields only while the app needs them.
- Never use a real secret in a `--dev` build.

BLOOD 0.0.30 sets these limits. [Appendix A](#appendix-a-what-blood-provides) links the evidence.

| Limit | Consequence |
| --- | --- |
| A runtime trap skips `defer`. | A wipe in a `defer` does not run after a trap. The process MUST exit after a trap. |
| Registers, spill slots, and compiler temporaries are not cleared. | Fragments of a key can remain after a wipe. |
| `Secret` does not lock memory pages, and no `mlock` call exists in the source. | A secret can reach swap space, a hibernation file, or a crash dump. |
| `str` cannot be the content of a `Secret`. | Keep a password in `Secret<Vec<u8>>`. If the interface toolkit returns a `str`, wipe it with `std.text.zeroize` after the copy. |
| `Secret.new` can leave a copy on the caller's stack. | Use `Secret.init_with` or `Secret.from_mut`. |

## Rationale

**AES-256-GCM instead of XChaCha20-Poly1305.** XChaCha20-Poly1305 was the preferred choice because random 192-bit nonces are safe. No BLOOD 0.0.30 package offers it to an app, although the AWS-LC archive behind `crypto.awslc` contains it. The app would need its own HChaCha20 or its own C binding. AES-256-GCM is the only authenticated cipher that both `std.crypto` and `crypto.awslc` offer, and WebCrypto offers it too. Plain AES-GCM has a short nonce, and the sealed box removes that risk with a new key for every encryption. XChaCha20-Poly1305 would still need the key commitment, so it would not make the sealed box simpler. [XAES-256-GCM](https://c2sp.org/XAES-256-GCM) also derives a key per message to extend the nonce.

**Key commitment.** AES-GCM and XChaCha20-Poly1305 both allow one ciphertext to decrypt under two keys. An attacker who can submit ciphertexts can use that property to test many password guesses at once ([partitioning oracle attacks](https://eprint.iacr.org/2020/1491)). The commitment prevents it. The [AWS Encryption SDK](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/algorithms-reference.html) also combines HKDF, AES-GCM, and a key commitment. The exact construction here is ours, so the review in question S4 must cover it.

**One account key per device.** A shared account key needs a keyset on the server, sealed by the master password and the Secret Key. After a revocation, every shared secret would need to change, including the printed Emergency Kit. With a key package for each device, the server never holds anything that depends on the password. The cost is one more algorithm, X25519, and a password that each device changes on its own.

**The keyset inside each backup.** A backup needs a key that depends on the password, but the app must not ask for the password every day or keep the unlock key. The keyset gives both. It also means that an old backup reveals the account key of its time to someone with the old secrets. That is why a new keyset always has a new account key.

**A fixed layout instead of CBOR.** BLOOD has a `cbor` package with deterministic encoding. A CBOR decoder must still reject long integer forms, indefinite lengths, unsorted maps, and duplicate keys, and two libraries must agree on all of those cases. A fixed layout has no such choices, and its header bytes serve directly as associated data. The cost is that every new field needs a new format version.

**Files instead of SQLite.** BLOOD has a SQLite implementation, `bsqlite`. This format needs one operation from a database, an atomic change of many objects. Immutable files and one rename provide it with less code to trust. The cost is that each save writes a new manifest, which can reach 16 MB at the maximum counts.

**One lane for Argon2id.** `crypto.awslc` and `std.crypto` both compute all lanes on one thread. More lanes would help an attacker with parallel hardware and would not make unlocking faster. RFC 9106 recommends 3 passes and 64 MiB when memory is limited. The default here uses 4 times that memory.

**No Argon2id secret input.** Argon2id has an optional secret input that could take the Secret Key. The `crypto.Crypto` service in BLOOD does not expose it, so HKDF combines the two secrets instead.

## Appendix A: What BLOOD provides

This appendix is informative. It describes the source at tag [`v0.0.30`](https://github.com/anomalyco/blood/tree/v0.0.30), commit `c28f09053cb2fdabfd3bd6ee6aa8222ad3614309`. The installed compiler reports `blood 0.0.30`. `crypto.awslc` is the package in `pkg/crypto/awslc`. It implements the `crypto.Crypto` service from `pkg/crypto`.

| Algorithm | `std.crypto` | `crypto.awslc` |
| --- | --- | --- |
| Argon2id | Yes, [`argon2.blood`](https://github.com/anomalyco/blood/blob/v0.0.30/std/crypto/argon2.blood#L744) | Yes, [`argon2_hash_into`](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/crypto/awslc/README.md), without a secret input |
| HMAC-SHA-256 | Yes, [`hmac.blood`](https://github.com/anomalyco/blood/blob/v0.0.30/std/crypto/hmac.blood#L706) | Yes, `hmac_sha256` |
| HKDF-SHA-256 | Yes, [`hkdf.blood`](https://github.com/anomalyco/blood/blob/v0.0.30/std/crypto/hkdf.blood#L258) | Not in the binding. The app would build it from `hmac_sha256`. |
| SHA-256 | Yes, [`sha256.blood`](https://github.com/anomalyco/blood/blob/v0.0.30/std/crypto/sha256.blood#L195) | Not in the binding |
| AES-256-GCM | Yes, [`aes_gcm.blood`](https://github.com/anomalyco/blood/blob/v0.0.30/std/crypto/aes_gcm.blood#L1615) | Yes, `aes_gcm_seal_into` and `aes_gcm_open_into` |
| XChaCha20-Poly1305 | No | No. The archive has it, but the binding does not. |
| ChaCha20-Poly1305, 96-bit nonce | Yes, [`chacha20_poly1305.blood`](https://github.com/anomalyco/blood/blob/v0.0.30/std/crypto/chacha20_poly1305.blood#L1622) | No |
| Ed25519 | Yes, [`ed25519.blood`](https://github.com/anomalyco/blood/blob/v0.0.30/std/crypto/ed25519.blood#L23) | Yes, `ed25519_public_key`, `ed25519_sign`, and `ed25519_verify` |
| HPKE | No. The app would build it from X25519, HKDF, and AES-GCM. | Not in the binding |
| X25519 | Yes, [`x25519.blood`](https://github.com/anomalyco/blood/blob/v0.0.30/std/crypto/x25519.blood#L174) | Not in the binding |
| Constant-time comparison | Yes, [`ct.blood`](https://github.com/anomalyco/blood/blob/v0.0.30/std/crypto/ct.blood#L24) | Not in the binding |
| Wiped secret type | Yes, [`secret.blood`](https://github.com/anomalyco/blood/blob/v0.0.30/std/crypto/secret.blood#L51) | No, but it clears its own temporary buffers |
| Random bytes | [`std.sys.Random`](https://github.com/anomalyco/blood/blob/v0.0.30/std/rand.blood#L170), outside `std.crypto` | No |

The full list of `crypto.awslc` operations is in [`service.blood`](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/crypto/service.blood). [Signature validation](#signature-validation) compares the two Ed25519 implementations.

#### What the `crypto.awslc` binding leaves out

The binding is small. [`crypto_shim.c`](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/crypto/awslc/crypto_shim.c#L75) exports 8 C functions, for HMAC, PBKDF2, Argon2, Ed25519, and AES-GCM. [`crypto_asym_shim.c`](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/crypto/awslc/crypto_asym_shim.c) exports 6 more, for RSA and ECDSA, which this format does not use. [`package.blood`](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/crypto/awslc/package.blood) allows only those 14.

The package declares the `.Random` capability since 0.0.29, because AWS-LC draws random bytes for RSA and ECDSA. A package that depends on it must grant that capability.

The native archive that the package pins contains more. We listed the symbols of `lib/libanomaly_awslc_crypto.a` in the macOS arm64 archive (SHA-256 `b9ff7f1cbf1bcceb60e4c78c48d214957379593a1989ffe4d21de87d210dc942`) with `nm`, and found `EVP_aead_xchacha20_poly1305`, `HKDF_extract`, `HKDF_expand`, `X25519`, `EVP_hpke_x25519_hkdf_sha256`, `SHA256`, and `CRYPTO_memcmp`, each with the prefix `anomaly_awslc_`. We did not check the archives for other systems. A larger binding could therefore offer all of them without new native libraries.

#### Where Argon2id comes from

AWS-LC does not provide the Argon2id that `crypto.awslc` uses. It comes from the reference implementation, `phc-winner-argon2` `20190702`, in a second library of the same archive, `lib/libanomaly_argon2.a`. The function [`blood_crypto_argon2`](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/crypto/awslc/crypto_shim.c#L132) calls `argon2_ctx` with one thread. In `std.crypto`, Argon2id is BLOOD code. In 0.0.28, both gave the same output for the default parameters and for the lower bounds.

BLOOD documents this audit status:

- **`std.crypto`** is ["early pre-alpha and unaudited"](https://github.com/anomalyco/blood/blob/v0.0.30/std/crypto/README.md). The BLOOD project runs constant-time checks and [Wycheproof vectors](https://github.com/anomalyco/blood/blob/v0.0.30/tools/wycheproof/README.md) on parts of it. Argon2 is in none of those checks.
- **`crypto.awslc`** links AWS-LC 5.19.0 and the reference Argon2 `20190702` as prebuilt archives with pinned SHA-256 hashes. Its [README](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/crypto/awslc/README.md) says that the bindings and the C shims are unaudited, and it makes no FIPS claim. It runs native C code in the app's process. BLOOD's Wycheproof run covers `std.crypto` and `pkg/tls`, not `crypto.awslc`.

Other parts of BLOOD that this format depends on:

| Need | What exists |
| --- | --- |
| NFC | [`std/text/norm.blood`](https://github.com/anomalyco/blood/blob/v0.0.30/std/text/norm.blood) has the steps for single characters, with Unicode 18.0.0 data. The app would write the loop over a string. |
| `Cn`, `Cc`, and `Zs` in Unicode 16.0.0 | [`pkg/regex/ucd/ucd.blood`](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/regex/ucd/ucd.blood#L335) |
| Durable atomic replacement | [`std.sys.Fs.write`](https://github.com/anomalyco/blood/blob/v0.0.30/std/sys/fs.blood#L133) flushes the file, renames it, and flushes the directory. It creates files with mode `0600`. `write_durable` uses `0644` less the umask. |
| Directory flush on Windows | [A no-op](https://github.com/anomalyco/blood/blob/v0.0.30/std/sys/pal/win/fs/io.blood#L1025). The [commit protocol](#commit-protocol) needs one. |
| Simulated power loss | [`std.sim.SimFs`](https://github.com/anomalyco/blood/blob/v0.0.30/std/sim/fs.blood) |
| Operating system credential store | [`ui.desktop.CredentialHost`](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/ui/desktop/cred.blood) in `pkg/ui/desktop`. It uses the [macOS Keychain](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/ui/desktop/cred_darwin.blood) and fails with `Unsupported` on other systems. |
| Emergency Kit PDF | [`pkg/pdf`](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/pdf/README.md) parses, splits, and merges pages. We found no function that creates a new page. |
| QR code | No encoder or decoder found in `std` or `pkg` |

## Open questions for Guilherme

- **F1.** Answered. The provider is `crypto.awslc`. See [Decisions](#decisions).
- **F2. Is one account key per device the right answer to TM1?** This document proposes it, and it meets VF-4 of the sync protocol. It adds X25519. The other choice is one shared account key. Every revocation would then replace the account key, the Secret Key, and the Emergency Kit on every device.
- **F3. Is a separate master password on each device acceptable?** It follows from F2. A change on one device does not reach the others, so the person can end up with different passwords.
- **F4. Are 256 MiB and 3 passes the right cost for Argon2id?** This is part of TM10. Guilherme approved the values [for now](#decisions). They still need a measurement on the slowest computer that the app will support, with an entry in the [research log](../empirical-research.md), before the first release.
- **F5. Should the app keep the Secret Key in the operating system's credential store?** This is part of TM4. BLOOD 0.0.30 can use the macOS Keychain, but no store on Windows or Linux. With the file, any process that runs as the same user can read the Secret Key.
- **F6. Which backup defaults does the app use?** This is part of V5 and SY-11. The proposal is a backup within 24 hours of a change, 10 files kept, and a warning after 7 days. Each device writes its own backups. The app asks for a folder during setup, but it does not require one.
- **F7.** Answered. X25519, HKDF, SHA-256, and constant-time comparison come from [`crypto/`](../../crypto/README.md), our own binding to the AWS-LC archive that `crypto.awslc` pins. [Issue #16](https://github.com/seirei-app/seirei-pass/issues/16) records the decision. The answer does not change any byte of this format.
