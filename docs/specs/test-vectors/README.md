# Test vectors

This directory holds byte-level test vectors for the [vault format](../vault-format.md) and the [sync protocol](../sync-protocol.md). The BLOOD app and the TypeScript code share no source code, so these files are how we know that both produce and accept the same bytes.

These files exist so far. All three belong to the sync protocol:

- [`ed25519-verify.json`](ed25519-verify.json): the [Ed25519 verification rule](../sync-protocol.md#ed25519-verification-rule)
- [`operation-header.json`](operation-header.json): the 131 bytes of an [operation header](../sync-protocol.md#operation-structure)
- [`head-statement.json`](head-statement.json): the 98 bytes of a [head statement](../sync-protocol.md#head-statements)

The vault format vectors arrive with its first implementation. This page defines their file format and lists the cases that they must cover. The key words "MUST", "MUST NOT", and "SHOULD" have the meaning that the vault format gives them.

The sync protocol adds its own groups here in the same format, including the edge cases of Ed25519 in `ed25519-verify.json`.

## Rules

- A change to the vault format MUST change the affected vectors in the same pull request.
- An implementation MUST run every case in every file. An unknown file, operation, or field is a failure, not a skip.
- The vectors run [locally before each merge](#when-the-vectors-run).
- Two independent implementations MUST agree on a vector before it is merged. One of them SHOULD NOT share a cryptographic library with the other.
- A vector MUST NOT contain a real password, key, or vault. [Test inputs](#test-inputs) says how to make inputs.
- A published vector MUST NOT change, unless it is wrong. A new format version gets new files, such as `item.v2.json`.

## When the vectors run

Seirei Pass does not use GitHub Actions. All checks run locally with [`scripts/check`](../../../scripts/check), as the [design principles](../../design-principles.md#where-merge-checks-run) describe. So far, that script runs vectors for the primitives in [`crypto/`](../../../crypto/README.md#tests), and every file in this directory against the [sync server](../../../server/README.md#checks). The first implementation of the format MUST add these checks to it:

- Every vector in this directory, against each implementation that exists.
- The [Wycheproof](https://github.com/C2SP/wycheproof) vectors, against the app's crypto provider, `crypto.awslc`.

The pull request states which checks passed, on which commit, and on which machine. A check that fails or cannot run blocks the merge.

## Files

Each file is UTF-8 JSON and covers one group from the [plan](#plan):

```text
docs/specs/test-vectors/<group>.json
```

A file has these fields, and no others:

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | number | Version of this file format. It is 1. |
| `format_version` | number | Version of the vault format |
| `group` | string | The same name as the file |
| `cases` | array | The cases |

A case has these fields, and no others:

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | Unique in the directory, for example `item-007` |
| `comment` | string | What the case shows |
| `section` | string | The specification file and an anchor, for example `vault-format.md#type-3-item` |
| `operation` | string | One of the [operations](#operations) |
| `input` | object | Inputs of the operation |
| `output` | object | Expected result. Present if the operation succeeds. |
| `error` | string | Expected error code. Present if the operation fails. |

Each case has exactly one of `output` and `error`.

Values use these encodings:

- Bytes are lowercase hexadecimal strings with an even number of digits.
- A `u64` is a decimal string. A smaller integer is a JSON number.
- Text is a JSON string. Characters outside printable ASCII use `\u` escapes, so that an editor cannot normalize them.
- Text that is not valid Unicode appears as bytes. A string with a lone surrogate uses a `\u` escape and applies only to implementations whose strings can hold one.

This example shows the shape. Its values are placeholders, not a vector.

```json
{
	"schema": 1,
	"format_version": 1,
	"group": "sealed-box",
	"cases": [
		{
			"id": "sealed-box-001",
			"comment": "Placeholder that shows the shape of a case",
			"section": "vault-format.md#sealed-boxes",
			"operation": "open",
			"input": { "key": "<hex>", "purpose": 4, "aad": "<hex>", "sealed": "<hex>" },
			"error": "E_COMMITMENT"
		}
	]
}
```

## Operations

| Operation | Input | Output |
| --- | --- | --- |
| `normalize_password` | Text | Bytes |
| `format_secret_key` | Secret Key | Text, `secret_key_id`, and the kit ID |
| `parse_secret_key` | Text | Secret Key |
| `derive_unlock_key` | Normalized password, Secret Key, `KdfParams`, account ID | `stretched`, `prk`, and the unlock key |
| `pad`, `unpad` | Bytes and the list of sizes | Bytes |
| `seal` | Key, purpose, associated data, plaintext, and `seal_salt` | `prk`, `okm`, the commitment, and the sealed box |
| `open` | Key, purpose, associated data, and sealed box | Plaintext |
| `encode` | Structure name and field values | Bytes |
| `decode` | Structure name and bytes | Field values |
| `seal_object` | Field values, keys, and every `seal_salt` | Object bytes and their SHA-256 |
| `open_object` | Object bytes, keys, and the expected reference | Field values |
| `check_account` | The files of an account, the password, and the Secret Key | Field values of every object |
| `make_key_package` | Vault key, vault ID, epoch, recipient device ID and public key, and the ephemeral private key | HPKE shared secret, `vault_key_id`, and the key package |
| `open_key_package` | Key package, vault ID, epoch, the recipient's private key and device ID, and the `vault_key_id` already known for the epoch, if any | Vault key |
| `seal_change_set` | Item versions, vault key, vault ID, epoch, author device ID, sizes, and `seal_salt` | Payload |
| `open_change_set` | Payload, vault key, vault ID, epoch, author device ID, and sizes | Item versions |
| `seal_backup` | Content, `backup_id`, `created_at`, keyset, account key, backup key, and every `seal_salt` | File bytes, or their SHA-256 |
| `open_backup` | File bytes, normalized password, and Secret Key | Content |
| `qr_payload` | Secret Key | The text in the QR code, its mode, and the smallest version at level Q |
| `derive_device` | Ed25519 seed and X25519 private key | Both public keys and the device ID |
| `ed25519_check_key` | `public_key` | `key_valid`, the result of the [key check](../sync-protocol.md#key-check) |
| `ed25519_verify` | `public_key`, `message`, and `signature` | `key_valid`, and `signature_valid`, the result of the [signature check](../sync-protocol.md#signature-check) |

Outputs include the intermediate values, so that a failure shows which step differs. `seal`, `seal_object`, `make_key_package`, `seal_change_set`, and `seal_backup` take their random values as inputs. Only a test build may offer those inputs.

For `OperationHeader` and `HeadStatement`, the output of `encode` has these fields:

| Field | Content |
| --- | --- |
| `bytes` | The encoded structure |
| `layout` | The name, the offset, and the length of each field, in order |
| `labelled` | `enc("operation", header)` or `enc("head-statement", statement)`, which the device signs |

Their `decode` cases cover only what the decoder of these two structures checks: the length, an all-zero `vault_id`, and a `u64` that is too large. A wrong `protocol_version` or `kind` decodes, and [log validity](../sync-protocol.md#log-validity) rejects it. The server has one error for every malformed input, so its test checks only that it rejects these cases.

The two `ed25519` operations always succeed, because "invalid" is their result and not an error. An implementation that throws for one of these cases fails it.

For each `encode` case, the runner MUST also decode the output and compare it with the input. For each successful `decode` case, it MUST encode the result again and compare the bytes.

## Test inputs

Every key, ID, salt, and seed in a vector is the start of this hash:

```text
SHA-256("seirei-pass test vector" || 0x00 || case id || 0x00 || field name)
```

In `ed25519-verify`, the fields are `seed` for the signing key, `nonce` for the scalar of `R` (little-endian, modulo `L`), and `message`. A case that needs a special `k` appends a 4-byte counter to the message. `ed-02-4` also uses `other seed`.

In `operation-header` and `head-statement`, the field names are those of the structure. Only the fields that hold bytes come from the hash.

Anyone can therefore confirm that a value is test data. An input that must have a special form, such as an all-zero ID or a low-order point, is written out and explained in `comment`. A password in a vector MUST start with `test `, unless the case tests how a password starts.

The secret scan in `scripts/check` may report these files. An exception MUST name this directory only.

## Plan

Each negative case MUST contain one defect, unless it tests the order of the checks. The [decoder rules](../vault-format.md#decoder-rules) then give it one possible error.

### Structures

Each structure below needs its own positive and negative cases.

| Group | Structures |
| --- | --- |
| `keyset` | Keyset and `KdfParams` |
| `vault-key` | Vault key |
| `item` | Item |
| `item-version` | `ItemVersion` and `Field` |
| `device-key` | Device key |
| `sync-state` | Sync state |
| `sync-record` | Sync record |
| `manifest` | Manifest, `ManifestContent`, `VaultEntry`, `VaultKeyEntry`, `ItemEntry`, and `SyncRecordEntry` |
| `head` | Head |
| `secret-key-file` | Secret Key file |
| `key-package` | Key package |
| `change-set` | Sealed change set |
| `backup` | Backup file, backup content, and `BackupItem` |

The positive cases for each structure are:

- A typical value.
- The smallest value: empty lists and empty strings where the limits allow them.
- Each length and count at its maximum. A generator script MAY replace a file that would be larger than 1 MiB.
- Each `u64` at 1 and at its own maximum.

The negative cases for each structure are:

| Defect | Error |
| --- | --- |
| Input cut at each field boundary, and in the middle of each field | `E_TRUNCATED`, or `E_LIMIT` for a change set |
| One extra byte at the end | `E_TRAILING`, or `E_LIMIT` for a change set |
| Wrong magic | `E_MAGIC` |
| Format version 0, 2, and 65535 | `E_VERSION` |
| The type number of each other structure | `E_TYPE` |
| Each length and count one above its maximum, and at 4294967295 | `E_LIMIT` |
| Each `id` set to zero, and each field that the specification marks "not 0" set to 0 | `E_VALUE` |
| Each `u64` one above its maximum | `E_VALUE` |
| Invalid UTF-8 in each `str`: a stray continuation byte, an overlong form, an encoded surrogate, and a cut sequence | `E_UTF8` |
| Each sorted list with two entries swapped, and with a repeated entry | `E_ORDER` |
| One bit changed in the ciphertext, in the tag, and in each header field that is only associated data | `E_AUTH` |
| One bit changed in the salt and in the commitment, and a wrong key | `E_COMMITMENT` |
| One bit changed in `account_id` or in the KDF salt of a keyset, which changes the unlock key | `E_COMMITMENT` |
| `account_key_id` or `epoch` changed to the ID of a key that the app does not have, in an object that the key opens | `E_CONTEXT` |
| Each reference that names another object of the same type | `E_CONTEXT` |

A structure without a header, a list, or a sealed box skips the cases that do not apply to it. A case below replaces a row of the table if they disagree. Some structures need more cases:

- `item` and `change-set` need each `E_PADDING` condition that their sealed length allows. A sealed length that is not an allowed size is `E_LIMIT`.
- `item` needs an item version of 261,120 bytes, and one of 261,121 bytes, which is `E_LIMIT`.
- `keyset` needs a changed `secret_key_id` and a changed `account_key_id`. The first is `E_SECRET_KEY`, and the second is `E_AUTH`.
- `item` needs an encoded item version of 508 and 509 bytes, which are the two sides of the first padding step.
- `item` needs an `item_id` and a `change_id` inside that differ from the ones outside, which is `E_CONTEXT`.
- `item` needs a pair of objects from before and after a vault key rotation. Only `epoch` and `sealed_item_key` differ.
- `item-version` needs an unknown `item_type` and an unknown `kind`, which a decoder accepts and keeps.
- `item-version` needs a deleted and an omitted version with a title, a tag, or a field, and a version that is its own parent. All are `E_VALUE`.
- `item-version` needs a title that starts with a byte order mark, and a title in NFD. Both keep their bytes.
- `device-key` needs a private key that does not match each public key, and a wrong device ID. All are `E_KEY_PAIR`.
- `key-package` needs a wrong vault ID, epoch, and private key, and an `encapsulated_key` that gives an all-zero result. All are `E_AUTH`.
- `key-package` needs a `recipient_device_id` of another device, a package that opens to a key with another `vault_key_id`, and a package whose `vault_key_id` differs from the one already known for the epoch. All are `E_CONTEXT`.
- `change-set` needs a wrong vault ID, epoch, and author. All are `E_AUTH`.
- `backup` needs content that fills one chunk exactly, content that needs one more chunk, and an account without items.
- `backup` needs two chunks that changed places, a missing last chunk, a missing first chunk, and a chunk from another backup with the same key. All are `E_AUTH`.
- `backup` needs a file length that is not allowed, which is `E_TRUNCATED`. This includes one extra byte at the end.
- `backup` needs each `E_PADDING` condition, including a content length that is larger than the stream. A content length of 1 and of 27,000,000,001 is `E_LIMIT`. The other rows about lengths and `u64` values do not apply to the content length.
- `backup` and `manifest` need no positive case at the maximum length of the whole content, because the other limits are reached first.
- `backup` needs a deleted version and an item of type 3, which are `E_VALUE`, and an item whose vault is not in the list, which is `E_CONTEXT`.
- `backup` needs a wrong password, which is `E_COMMITMENT`, and a wrong Secret Key, which is `E_SECRET_KEY`. It also needs the keyset of another account with the same two secrets, which is `E_COMMITMENT` on `sealed_backup_key`.
- `item-version` needs these cases for the order of the checks: two tags in the wrong order and a trailing byte (`E_ORDER`), a second parent that is all zero (`E_VALUE`), a count of 3 tags followed by one tag of length 0 (`E_LIMIT`), and a deleted version with a title that is also cut short (`E_TRUNCATED`).
- `head` and `secret-key-file` need a wrong checksum, which is `E_CHECKSUM`.

### Keys and algorithms

| Group | Positive cases | Negative cases |
| --- | --- | --- |
| `password` | ASCII, composed and decomposed forms of one password, a Hangul syllable, a no-break space, leading and trailing spaces, an emoji, and 1,024 bytes after normalization | Empty text, 1,025 bytes, a control character, a code point that no Unicode version assigns, U+20C1, which Unicode 17.0 added, and a lone surrogate |
| `secret-key` | The canonical text, its QR code content, lowercase, no hyphens, extra spaces, and `O`, `I`, and `L` in place of digits | One changed character, a wrong prefix, 34 and 36 characters, the letter `U`, and a URL that contains the text |
| `kdf` | The default parameters, and each parameter at both bounds | Each parameter one step outside each bound, `parallelism` 2, and `kdf_version` 0 and 2 |
| `sealed-box` | Empty, 1-byte, 32-byte, and 1 MiB plaintext, and each purpose | A wrong key, purpose, and associated data, and a box of 79 bytes |
| `labelled-value` | Each label with its fields | A wrong label, and a label without its zero byte |
| `padding` | Content of 0, 508, 509, and 262,140 bytes | Each `E_PADDING` condition |
| `account` | A new account, and the state after each row of the [key change table](../vault-format.md#key-changes) | A missing object and a changed file, which are `E_HASH`, a head and a manifest that disagree, an old keyset with the current manifest, and an item under an old epoch |

A wrong purpose changes the commitment, so its error is `E_COMMITMENT`. Wrong associated data is `E_AUTH`. A box shorter than 80 bytes is `E_TRUNCATED`, and a wrong label is `E_VALUE`.

The [sync protocol](../sync-protocol.md) lists the Ed25519 cases. They MUST include every row of the [provider comparison](../vault-format.md#signature-validation), because those are cases where real libraries disagree.

## Checks beyond vectors

A vector covers one input that someone chose. The [design principles](../../design-principles.md#verify-beyond-example-tests-where-failure-costs-most) ask for more in this area. The implementation needs these checks as well:

| Property | Harm if it breaks | Method |
| --- | --- | --- |
| Decoding an encoded value returns the same value. | Saved data changes. | Generated values |
| A decoder returns an error or a value that encodes to the same bytes. It never crashes. | A damaged file crashes the app, or two implementations disagree. | Generated and mutated bytes, run through both implementations |
| A crash at any step of a save, or of the cleanup after the next start, leaves the old account or the new account. | A person loses passwords. | Simulated power loss at every write, flush, rename, and deletion, including a second crash during recovery |
| A crash, a full disk, or a wrong clock during a backup leaves every older good backup in place, and retention keeps the newest ones. | A person has no backup when they need one. | Simulated power loss and write errors in the backup folder |
| A backup restores to the same items, and it never changes an existing vault. | A restore loses or rolls back data. | Generated accounts, restored into empty and full accounts |
| No two sealed boxes share a salt. | AES-GCM reuses a nonce. | A counting random source in tests |

The Emergency Kit is a PDF, so its bytes are not part of a vector. A test MUST decode the QR code from a rendered kit and compare it with the Secret Key text.

The Wycheproof run covers AES-256-GCM, HMAC, HKDF, X25519, and Ed25519, from whichever library the app takes each one. Where Wycheproof accepts an Ed25519 signature that our rule rejects, our rule wins, and the test names the case. The Argon2id vector in RFC 9106 uses a secret value and associated data, which the `crypto.Crypto` service in BLOOD does not accept. The `kdf` group covers Argon2id instead.

These checks do not show that the construction is secure. Question S4 of the [project goals](../../project-goals.md#security) covers that review.
