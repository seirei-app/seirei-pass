# Test vectors

This directory holds byte-level test vectors for the [vault format](../vault-format.md) and the [sync protocol](../sync-protocol.md). The BLOOD app and the TypeScript code share no source code, so these files are how we know that both produce and accept the same bytes.

Three files belong to the sync protocol:

- [`ed25519-verify.json`](ed25519-verify.json): the [Ed25519 verification rule](../sync-protocol.md#ed25519-verification-rule)
- [`operation-header.json`](operation-header.json): the 131 bytes of an [operation header](../sync-protocol.md#operation-structure)
- [`head-statement.json`](head-statement.json): the 98 bytes of a [head statement](../sync-protocol.md#head-statements)

The vault format has 17 files, one for each of these groups in the [plan](#plan): `account`, `account-pairing`, `device-key`, `extension-pairing`, `head`, `item`, `item-version`, `kdf`, `keyset`, `manifest`, `manifest-agent-extension`, `padding`, `password`, `sealed-box`, `secret-key`, `secret-key-file`, and `vault-key`. [How the vault vectors were made](#how-the-vault-vectors-were-made) says where they come from and what they leave out. The groups `backup`, `change-set`, `key-package`, `labelled-value`, `sync-record`, and `sync-state` do not exist yet, because nothing implements them.

This page defines the file format and lists the cases that the files must cover. The key words "MUST", "MUST NOT", and "SHOULD" have the meaning that the vault format gives them.

The sync protocol adds its own groups here in the same format, including the edge cases of Ed25519 in `ed25519-verify.json`.

## Rules

- A change to the vault format MUST change the affected vectors in the same pull request.
- An implementation MUST run every case in every file. An unknown file, operation, or field is a failure, not a skip.
- The vectors run [locally before each merge](#when-the-vectors-run).
- Two independent implementations MUST agree on a vector before it is merged. One of them SHOULD NOT share a cryptographic library with the other.
- A vector MUST NOT contain a real password, key, or vault. [Test inputs](#test-inputs) says how to make inputs.
- A published vector MUST NOT change, unless it is wrong. A new format version gets new files, such as `item.v2.json`.

## When the vectors run

Seirei Pass does not use GitHub Actions. All checks run locally with [`scripts/check`](../../../scripts/check), as the [design principles](../../design-principles.md#where-merge-checks-run) describe. That script runs these vectors:

- The files of the sync protocol, against the [sync server](../../../server/README.md#checks).
- The files of the vault format and `ed25519-verify`, against the [vault core](../../../vault/README.md#tests). The server never receives anything that the files of the vault format cover.
- The [Wycheproof](https://github.com/C2SP/wycheproof) vectors, against the primitives in [`crypto/`](../../../crypto/README.md#tests), AES-256-GCM in `crypto.awslc`, and Ed25519 and X25519 in the vault core's `Crypto` interface.

An implementation MUST add its own run of the files that apply to it. Both runs know the names of all files, and an unknown file is a failure in each.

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

### Field names of the vault operations

The operations of the vault groups use these JSON fields:

| Operation | `input` | `output` |
| --- | --- | --- |
| `normalize_password` | `text`, or `bytes` for text that is not valid Unicode | `bytes` |
| `format_secret_key` | `secret_key` | `text`, `secret_key_id`, `kit_id` |
| `parse_secret_key` | `text` | `secret_key` |
| `derive_unlock_key` | `password` (normalized bytes), `secret_key`, `kdf_params`, `account_id` | `stretched`, `prk`, `unlock_key` |
| `pad` | `content`, `sizes` | `padded` |
| `unpad` | `padded`, `sizes` | `content` |
| `seal` | `key`, `purpose`, `aad`, `plaintext`, `seal_salt` | `prk`, `okm`, `commitment`, `sealed` |
| `open` | `key`, `purpose`, `aad`, `sealed` | `plaintext` |
| `encode` | `structure`, `value` | `bytes` |
| `decode` | `structure`, `bytes` | `value` |
| `seal_object` | `structure`, `value`, `keys`, `seal_salts` | `bytes`, `sha256` |
| `open_object` | `structure`, `bytes`, `keys`, `reference` | `value` |
| `check_account` | `files`, `password` (normalized bytes), `secret_key` | `value` |

`seal_salts` follow the order of the sealed boxes in the object. The names inside `value` are those of the specification, with these exceptions:

- A computed field is left out: `checksum` in `Head`, `check` and `secret_key_id` in `SecretKeyFile`, and every sealed length.
- A sealed box appears as its plaintext: `account_key`, `vault_key`, `item_key`, `version`, `content`, or `signing_seed` and `agreement_private_key`. The fields of `PairingContent` are directly in the value of `Pairing`.

These structures also need `keys` and a `reference`. A reference that does not match is `E_CONTEXT`.

| Structure | `keys` | `reference` |
| --- | --- | --- |
| `Keyset` | `unlock_key`, `secret_key_id` of the Secret Key in use | `account_id` |
| `VaultKey` | `account_key`, `account_key_id` | `account_id`, `vault_id`, `epoch` |
| `DeviceKey` | `account_key`, `account_key_id` | `account_id` |
| `Item` | `vault_keys`, a list of `vault_id`, `epoch`, and `key` | `vault_id`, `item_id`, `change_id` |
| `Manifest` | `account_key`, `account_key_id` | `account_id`, `sequence`, `keyset_hash` |
| `Pairing` | `account_key`, `account_key_id` | `account_id`, `pairing_id` |

`decode` of a `ManifestContent` does not check the rules between its lists. `open_object` of a `Manifest` does. `decode` accepts only the complete form, and `open_object` and `check_account` also accept [the earlier draft](../vault-format.md#manifests-of-the-earlier-draft). The value of such a manifest has empty lists and zero hashes in the missing fields.

In `check_account`, `files` maps each path inside the account directory to its bytes. A runner that writes `files` to a disk needs one that tells uppercase from lowercase, because `account-pairing-024` has a name in uppercase. `files` cannot express a directory or a link, so an implementation needs its own test for a block file of these kinds. The error is the first one that [opening the account](../vault-format.md#opening-an-account) meets. A missing file is `E_HASH`. The case fails also where the app would ask for the Secret Key or open the account as read-only. The value has the fields `account_id`, `sequence`, `vaults`, and `pairings`. Each pairing has `pairing_id` and the fields of `PairingContent`, in the order of the manifest. A [blocked](../vault-format.md#blocked-pairings) pairing is not in the list. No case has a manifest with an entry in a [field without an object](../vault-format.md#fields-without-an-object-yet), because the result changes when the object exists.

### Sync structures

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

In `ed25519-verify`, the fields are `seed` for the signing key, `nonce` for the scalar of `R` (little-endian, modulo `L`), and `message`. A case that needs a special `k` appends a 4-byte counter to the message. `ed-02-4` also uses `other seed`. RFC 8032 derives the scalar of `R` in another way, so signing the message of `ed-01-6` or `ed-01-7` with its seed gives another valid signature. A test of signing can use the exact bytes of `ed-01-1` to `ed-01-5`, whose seeds are in RFC 8032.

In `operation-header` and `head-statement`, the field names are those of the structure. Only the fields that hold bytes come from the hash.

Anyone can therefore confirm that a value is test data. An input that must have a special form, such as an all-zero ID or a low-order point, is written out and explained in `comment`. A password in a vector MUST start with `test `, unless the case tests how a password starts.

The secret scan in `scripts/check` takes these keys for real ones. [`.gitleaks.toml`](../../../.gitleaks.toml) turns off one rule, `generic-api-key`, for the JSON files in this directory. An exception MUST name this directory only.

## How the vault vectors were made

A Python script wrote the 17 files. It implements the vault format from the text of the specification, with its own encoders and strict decoders. Its author did not read the BLOOD code. The primitives come from OpenSSL, and the vault core uses AWS-LC and the reference Argon2 library, so the two share no cryptographic code. [R-007](../../empirical-research.md#r-007-do-two-independent-implementations-of-the-vault-format-agree) records the comparison.

The script has four versions. The second one adds the [website field](../vault-format.md#website), kind 3, for [issue #53](https://github.com/seirei-app/seirei-pass/issues/53). Its author did not read the BLOOD code either. It has its own check of a canonical origin, written from the [URL standard](https://url.spec.whatwg.org/), and uses no URL library.

The second version changes only `item-version.json`. The website cases are at the end, from `item-version-127`. One older case changed, `item-version-023`. It used kind 3 for an unknown kind, with a value that is not a website. Kind 3 now has a meaning, so a decoder must reject that value. The case now uses kind 65535. Every other case is the same, byte for byte.

The third version adds the [pairings](../vault-format.md#type-14-pairing) and the new fields of the [manifest](../vault-format.md#type-6-manifest), for [issue #57](https://github.com/seirei-app/seirei-pass/issues/57). Its author did not read the BLOOD code either, and wrote the key check of `extension_key` from RFC 8032 without a library. The new cases are in `account-pairing.json`, `extension-pairing.json`, and `manifest-agent-extension.json`. Each manifest now has the complete form, so `manifest.json` and `account.json` also changed. Their cases kept their IDs, their inputs, and their meaning. The other 12 files are the same, byte for byte.

The fourth version adds the [block files](../vault-format.md#blocked-pairings) of pairings. Its author worked from the specification alone, too. It adds only the cases from `account-pairing-020` on. Every other case and file is the same, byte for byte.

The script is not in the repository, because TypeScript is the only approved exception to BLOOD. The comments on [pull request #58](https://github.com/seirei-app/seirei-pass/pull/58) contain the fourth version, and the ones on [pull request #54](https://github.com/seirei-app/seirei-pass/pull/54) the second. [Pull request #34](https://github.com/seirei-app/seirei-pass/pull/34) contains the first version, with the SHA-256 `7c672f7556f373d3216d2d01165e33d01701e7acdc227e8500cf99dfe2d18c70`. To regenerate the files:

1. Join the code blocks of the comments on [pull request #58](https://github.com/seirei-app/seirei-pass/pull/58), in order, into `generate_vault_vectors_v4.py`. Its SHA-256 is `8e93d01fb587f2f5c7008c533c15d367722754624135779dfab63925aa1bac62`.
2. Run it with an empty directory as its argument. It needs [uv](https://docs.astral.sh/uv/), and takes less than a minute.

   ```sh
   uv run --python 3.14 --with cryptography==46.0.3 python generate_vault_vectors_v4.py <directory>
   ```

3. Compare the 17 files with the ones here. Every byte must be equal.

The files leave out these cases of the plan, because a file would be larger than 1 MiB:

- A sealed box with 1 MiB of plaintext. The largest here has 4,096 bytes.
- Padding of 262,140 bytes. The item in `account-006` has the largest padded size.
- A manifest with the maximum number of keys, items, sync records, or use log segments. The files show only that a decoder accepts each maximum count. One case has all 4,096 parts of exposed versions and then one extra byte, so it fails only after the last part.

`seal` and `open` in `sealed-box.json` cover the purposes 1 to 11, also those for sync and backups. The cases for purpose 15 are in `extension-pairing.json`. The purposes that are only [reserved](../vault-format.md#reserved-numbers) have none.

## Plan

Each negative case MUST contain one defect, unless it tests the order of the checks. The [decoder rules](../vault-format.md#decoder-rules) then give it one possible error.

### Structures

Each structure below needs its own positive and negative cases.

| Group | Structures |
| --- | --- |
| `keyset` | Keyset and `KdfParams` |
| `vault-key` | Vault key |
| `item` | Item |
| `item-version` | `ItemVersion`, `Field`, and `Website` |
| `device-key` | Device key |
| `sync-state` | Sync state |
| `sync-record` | Sync record |
| `manifest` | Manifest, `ManifestContent`, `VaultEntry`, `VaultKeyEntry`, `ItemEntry`, and `SyncRecordEntry`. The fields after `sync_records` are empty here. |
| `manifest-agent-extension` | The same, with `PairingEntry`, `UseLogSegmentEntry`, `ExposedVersionsEntry`, and the two hashes for the browser extension |
| `extension-pairing` | Pairing and `PairingContent` |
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
| One bit changed in `account_id` or in the KDF salt of a keyset, opened with the unlock key that the changed bytes give | `E_COMMITMENT` |
| `account_key_id` or `epoch` changed to the ID of a key that the app does not have, in an object that the key opens | `E_CONTEXT` |
| Each reference that names another object of the same type | `E_CONTEXT` |

A structure without a header, a list, or a sealed box skips the cases that do not apply to it. A case below replaces a row of the table if they disagree. Some structures need more cases:

- `item` and `change-set` need each `E_PADDING` condition that their sealed length allows. A sealed length that is not an allowed size is `E_LIMIT`.
- `item` needs an item version of 261,120 bytes, and one of 261,121 bytes, which is `E_LIMIT`.
- `keyset` needs a changed `secret_key_id` and a changed `account_key_id`. The first is `E_SECRET_KEY`, and the second is `E_AUTH`.
- `item` needs an encoded item version of 508 and 509 bytes, which are the two sides of the first padding step.
- `item` needs an `item_id` and a `change_id` inside that differ from the ones outside, which is `E_CONTEXT`.
- `item` needs a pair of objects from before and after a vault key rotation. Only `epoch` and `sealed_item_key` differ.
- `item-version` needs an unknown `item_type` and an unknown `kind`, which a decoder accepts and keeps. A vector for an unknown `kind` MUST use 65535, so that a new number never collides with it again.
- `item-version` needs these valid websites: each mode, both schemes, a port, an IPv4 and an IPv6 address, an `xn--` host, a host with one label, an origin of 300 bytes, and the smallest origin. It also needs an item with several websites, two of them with the same origin, and a website next to fields of other kinds.
- `item-version` needs the negative cases of the table above for the `value` of a website, which is a whole input of its own. A cut value is `E_TRUNCATED` and an extra byte after `mode` is `E_TRAILING`, also if the item around it is complete.
- `item-version` needs origins that are not canonical, which are `E_VALUE`: a byte order mark, a path, a query, a user name, uppercase letters, a default port, other wrong ports, an empty host, forbidden characters, a host that is not ASCII, other forms of an IPv4 or IPv6 address, another scheme, `null`, and no scheme.
- `item-version` needs `encode` cases for bad websites, because an encoder refuses them with the same errors. These cases have an `error` and no `output`.
- `item-version` needs websites with two defects, for the order of the checks. The origin comes before the mode, and the mode before an extra byte. A bad website comes before a later field, a byte after the item, and the rules for a deleted version. A wrong order of the tags comes before a bad website.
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
- `manifest-agent-extension` needs each new list alone and all of them together, each list at its maximum count, and entries of `use_log_segments` and `exposed_versions` whose vault is not in `vaults`, which is allowed. Each part of a sort key needs a pair of entries that differ only there.
- `manifest-agent-extension` needs a manifest of [the earlier draft](../vault-format.md#manifests-of-the-earlier-draft), which opens, and the same content with 1 and 75 more zero bytes, which is `E_TRUNCATED`. A cut of the sealed content exactly after `sync_records` is the one cut that is not an error. A `decode` of the earlier content is `E_TRUNCATED` too.
- `extension-pairing` needs names of 1 and 256 bytes, and of 0 and 257 bytes, which are `E_LIMIT`. It needs an `extension_key` that fails each rule of the [key check](../sync-protocol.md#key-check), which is `E_VALUE`.
- `extension-pairing` needs a `sealed_length` of 156 and 413, which is `E_LIMIT`, a box that another purpose sealed, which is `E_COMMITMENT`, and content that is valid except for a cut or an extra byte.

### Keys and algorithms

| Group | Positive cases | Negative cases |
| --- | --- | --- |
| `password` | ASCII, composed and decomposed forms of one password, a Hangul syllable, a no-break space, leading and trailing spaces, an emoji, and 1,024 bytes after normalization | Empty text, 1,025 bytes, a control character, a code point that no Unicode version assigns, U+20C1, which Unicode 17.0 added, and a lone surrogate |
| `secret-key` | The canonical text, its QR code content, lowercase, no hyphens, extra spaces, and `O`, `I`, and `L` in place of digits | One changed character, a wrong prefix, 34 and 36 characters, the letter `U`, and a URL that contains the text |
| `kdf` | The default parameters, and each parameter at both bounds | Each parameter one step outside each bound, `parallelism` 2, and `kdf_version` 0 and 2 |
| `sealed-box` | Empty, 1-byte, 32-byte, and 1 MiB plaintext, and each purpose | A wrong key, purpose, and associated data, and a box of 79 bytes |
| `labelled-value` | Each label with its fields | A wrong label, and a label without its zero byte |
| `padding` | Content of 0, 508, 509, and 262,140 bytes | Each `E_PADDING` condition |
| `account-pairing` | An account with one pairing, with 16 pairings, and with none left after a removal, a blocked pairing next to one that is not, also with a block file that is not empty, a block file of a pairing that the manifest does not name, a file whose name is almost the one of a block file, an account whose manifest has the form of [the earlier draft](../vault-format.md#manifests-of-the-earlier-draft), and the state after a master password change | A missing pairing and a changed one, which are `E_HASH`, and the files of two pairings that changed places in the manifest, which is `E_CONTEXT`. Also a pairing of another account and one under another account key, which are `E_CONTEXT`. A blocked pairing whose object is missing, which is `E_HASH`. |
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

The Wycheproof run covers AES-256-GCM, HMAC, HKDF, X25519, and Ed25519, from whichever library the app takes each one. Where Wycheproof accepts an Ed25519 signature that our rule rejects, our rule wins, and the test names the case. The Argon2id vector in RFC 9106 uses a secret value and associated data, which the `crypto.Crypto` service in BLOOD does not accept. [`vault/argon2_rfc`](../../../vault/argon2_rfc/package.blood) therefore runs it directly against the C library that `crypto.awslc` links, and the `kdf` group covers the service.

Wycheproof does not run HMAC yet, because nothing in the vault core calls HMAC directly.

These checks do not show that the construction is secure. Question S4 of the [project goals](../../project-goals.md#security) covers that review.
