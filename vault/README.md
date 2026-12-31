# seirei.vault

The vault core of Seirei Pass, in BLOOD. It creates, opens, edits, saves, and locks an account on this device, as the [vault format](../docs/specs/vault-format.md) defines it.

**Do not store real passwords with it.** Nobody has audited it, and the format lists [conditions](../docs/specs/vault-format.md) that are not met yet.

It does not implement sync, backup files, the Emergency Kit, password or key changes, migration, or Windows.

## API

The doc comments state every rule and error. [`smoke/main.blood`](smoke/main.blood) is a complete program that uses this API.

| Type | What it does | File |
| --- | --- | --- |
| `Account` | An unlocked account. It holds the lock, the keys, and the edits that are not saved. | [`account.blood`](account.blood) |
| `Password`, `SecretKey` | The two secrets. The caller wipes them. | [`password.blood`](password.blood), [`secret_key.blood`](secret_key.blood) |
| `ItemContent`, `ItemVersion` | What an item holds | [`item_version.blood`](item_version.blood) |
| `Crypto` | The one interface to all cryptography, which includes signatures and X25519 agreement. `Native` implements it. | [`crypto.blood`](crypto.blood) |
| `SecretKeyStore` | Where the device keeps the Secret Key. `SecretKeyStore.File` implements it. | [`secret_key_store.blood`](secret_key_store.blood) |

An `Account` works like this:

- `create` commits a new account with one vault. Call it only after the person has confirmed the Emergency Kit.
- `open` fails with `SecretKeyNeeded` if the stored Secret Key is missing or damaged. Ask the person, and call it again with the typed key. `WrongSecretKey` and `WrongPassword` are different errors.
- `add_item`, `update_item`, `delete_item`, and `add_vault` change memory only. `save` writes all changes in one commit.
- `with_item` lends one item to a closure. A saved item stays encrypted on the disk, and its plaintext exists only during that call. Do not copy secrets out of the closure.
- If an object is missing or damaged, the account opens read-only, and `damage` lists the objects.
- `lock` wipes every key and every decrypted item, and then releases the lock. It drops edits that are not saved.

Two results of a save need care:

- After `Failed`, the edits that were not saved did not reach the disk. They are still in memory.
- After `Unconfirmed`, the new state is visible, but a power loss can undo it. Call `save` again. If `create` ends this way, the account may exist in the accounts directory.

A `for` loop over `fields` works only inside this package, because a `Field` cannot be cloned. Use an index or `view_of()`.

## Choices that the specification leaves open

- **Argon2id** comes from `crypto.awslc`. The archive that it pins by SHA-256 contains the reference library `phc-winner-argon2` `20190702`, commit `62358ba2123abd17fccf2a108a301d4b52c01a7c`. A second binding would link the same code twice. [R-009](../docs/empirical-research.md#r-009-which-argon2id-does-the-vault-core-use) has the evidence.
- **Ed25519 results.** `ed25519_verify` returns `false` for malformed input of any length and never an error. `ed25519_sign` cannot see whether its message has a label, so the caller must make sure of that.
- **X25519 errors.** An all-zero shared secret is `Error.Auth`, the `E_AUTH` of the format. A wrong length is `Error.Backend`, because a decoder must check it before.
- **Every flush** is `F_FULLFSYNC` on macOS. The format allows `fsync` for some of them, but `std` does not offer it there. If a filesystem cannot flush a directory, a save fails.
- **An account with a syncing vault** does not open. An edit here could not write the outbox in the same commit, so it could get lost.

These parts follow a proposal that is still open for Guilherme. Each one is in one place, so that the answer can change it:

| Question | What the code assumes | Where |
| --- | --- | --- |
| [F2](../docs/specs/vault-format.md#open-questions-for-guilherme) | Each device has its own account key. | [`keyset.blood`](keyset.blood) |
| F3 | The password belongs to one device. Nothing here tells another device about it. | [`keyset.blood`](keyset.blood) |
| F5 | The Secret Key is in a file. | [`secret_key_store.blood`](secret_key_store.blood) |

F6 is about backups, which do not exist here.

## Limits

- Wiping a secret does not prove that no copy remains. The format lists the [limits of BLOOD](../docs/specs/vault-format.md#secrets-in-memory). No test looks at memory after a lock.
- `open` does not check or repair the modes of existing files and directories.
- `std` replaces `F_FULLFSYNC` with `fsync` on a filesystem that lacks it, and does not report this.
- The checks for symbolic links look at each directory before its use. They do not stop a process of the same user that swaps a directory at the right moment. The [threat model](../docs/threat-model.md#malware-with-the-users-privileges) excludes such a process.
- The tests have passed on macOS arm64 with BLOOD 0.0.28, and on Linux x86_64 with BLOOD 0.0.28 and 0.0.29. They have not run on Linux arm64.

## Tests

[`scripts/checks/vault`](../scripts/checks/vault) checks, lints, and tests this package. It then builds [`smoke/`](smoke/main.blood) for release and runs it on a real disk.

| Property | Test |
| --- | --- |
| The bytes match an independent implementation. | [`vector_tests.blood`](vector_tests.blood) runs every case of the 14 vault groups and of `ed25519-verify` in the [test vectors](../docs/specs/test-vectors/README.md). |
| A power loss leaves the old or the new account. | [`crash_tests.blood`](crash_tests.blood) cuts the power before and after every write, flush, rename, and deletion, also during recovery. |
| The parent of each new directory is flushed. The simulated disk cannot show this, so the test records the flushes. | [`crash_tests.blood`](crash_tests.blood) |
| A failed call or a full disk loses no edit. | [`fault_tests.blood`](fault_tests.blood) fails each call of a save. |
| Damage never passes unnoticed. | [`account_tests.blood`](account_tests.blood) flips one bit in every byte of every file, cuts each file at every length, and extends it. |
| Decoders accept only what an encoder writes. | [`property_tests.blood`](property_tests.blood) uses generated, damaged, and random bytes. |
| Wrong secrets, links, modes, and edits follow the rules. | [`account_tests.blood`](account_tests.blood), [`rules_tests.blood`](rules_tests.blood) |
| AES-256-GCM, Ed25519, X25519, and Argon2id are correct. | [`wycheproof_tests.blood`](wycheproof_tests.blood), the vectors of RFC 8032 and RFC 7748 in [`crypto_tests.blood`](crypto_tests.blood), and the RFC 9106 vector in [`argon2_rfc/`](argon2_rfc/rfc9106_tests.blood) |
| `Native` makes its own Ed25519 checks. | [`crypto_tests.blood`](crypto_tests.blood) puts a provider behind it that accepts every signature. |

The crash tests also run against commits that are wrong on purpose. One never flushes a file, one never flushes a directory, and one cleans up too early. Each must fail.
