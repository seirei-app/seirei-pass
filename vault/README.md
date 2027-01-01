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
| `Field`, `Website`, `WebsiteMode` | One field of an item, and the [website](#websites) that a field of kind 3 holds | [`item_version.blood`](item_version.blood), [`website.blood`](website.blood) |
| `Crypto` | The one interface to all cryptography, which includes signatures and X25519 agreement. `Native` implements it. | [`crypto.blood`](crypto.blood) |
| `PageMatch`, `SearchResult` | What the [website index](#website-index) returns | [`website_index.blood`](website_index.blood) |
| `PairingList`, `PairingSummary`, `PairingState` | What `Account.pairings` returns about a [browser extension pairing](#browser-extension-pairings) | [`pairing.blood`](pairing.blood) |
| `SecretKeyStore` | Where the device keeps the Secret Key. `SecretKeyStore.File` implements it. | [`secret_key_store.blood`](secret_key_store.blood) |

An `Account` works like this:

- `create` commits a new account with one vault. Call it only after the person has confirmed the Emergency Kit.
- `open` fails with `SecretKeyNeeded` if the stored Secret Key is missing or damaged. Ask the person, and call it again with the typed key. `WrongSecretKey` and `WrongPassword` are different errors.
- `add_item`, `update_item`, `delete_item`, `add_vault`, and `finish_pairing` change memory only. `save` writes all changes in one commit.
- `with_item` lends one item to a closure. A saved item stays encrypted on the disk, and its plaintext exists only during that call. Do not copy secrets out of the closure.
- If an object is missing or damaged, the account opens read-only, and `damage` lists the objects.
- `lock` wipes every key, every decrypted item, every pairing, and the website index, and then releases the lock. It drops edits that are not saved.

### Websites

A login holds each of its websites in one field of kind 3, as the [vault format](../docs/specs/vault-format.md#website) defines it.

- `Field.website(label, origin, mode)` makes the field. Without a `mode`, it is `SameSite`. It fails with the error of the format if the origin is not canonical, for example if it ends with a `/`.
- `field.as_website()` lends the origin and the mode of a field that `with_item` shows. It returns `.None` for a field of another kind.
- To add, change, or remove a website, pass the new content to `update_item`. `add_item` and `update_item` refuse a malformed website with `Rejected`, and then nothing changes.

### Browser extension pairings

An `Account` stores up to 16 pairings with the browser extension. [The specification](../docs/specs/browser-extension.md#pairing) has the steps of a pairing, and the [vault format](../docs/specs/vault-format.md#type-14-pairing) has the bytes.

1. `start_pairing()` makes a new signing key in memory and returns its public key, which the app sends to the extension. A new call, `cancel_pairing()`, and `lock` end the attempt and wipe the key.
2. `finish_pairing(name, extension_key)` adds the pairing in memory and returns its ID. Call it only after the person has confirmed the code and entered the master password, because it cannot check either. It always ends the attempt, also if it refuses the name or the key.
3. `save` commits the pairing. Then look at its state in `pairings()`, because one `save` can finish some pairings and not others:
   - `Saved`: tell the extension that the pairing works. It signs from now on, and not before.
   - Anything else: call `save` once more after `Unconfirmed`. If the pairing is still not `Saved`, call `remove_pairing`, and report a failure only if that succeeds. The pairing then never signs again, also if the account is locked before the disk works. Later saves and opens delete its files as soon as the disk allows that.
   - If `save` returns `Failed`, no edit was written. One reason can be that the disk does not take the block file of the new pairing. After `remove_pairing`, the other edits can be saved.
   - If `remove_pairing` fails too, the result is unknown. Say so.

These functions use the stored pairings:

- `sign_for_pairing(pairing, message)` returns a signature if the pairing is `Saved`, and `NotActive` in every other state. The signing seed never leaves the `Account`. It signs only a [labelled value](../docs/specs/vault-format.md#labelled-values) whose label starts with `seirei-pass/extension/v1/` and has more after it, so that a pairing key can never sign anything else.
- `pairings()` lists the pairings in a `Secret`, which the caller wipes. It never holds a seed. The [state](../docs/specs/vault-format.md#results-of-a-pairing) of each one says what the next open finds. `SaveUnconfirmed` and `RemovalUnconfirmed` mean that nobody knows.
- `remove_pairing(pairing)` wipes the signing seed at once and needs no master password. It also [blocks](../docs/specs/vault-format.md#blocked-pairings) the pairing on the disk right away. If it succeeds, no later open lets the pairing sign. After `NotRecorded`, the pairing can come back, and the state is `RemovalUnconfirmed`, so do not report it as done. Call `remove_pairing` again. `save` tries again too, and it still writes the other edits if that fails. It then returns `Unconfirmed`. In a read-only account, only `remove_pairing` tries again. `lock` tries once more in any case.
- A pairing leaves the list only when no later open can let it sign. One that an open cannot read is in `damage` and not in the list, and `remove_pairing` works for it too. `NotFound` from `remove_pairing` therefore means that the pairing is gone for good. A `Removed` pairing stays in the list until a `save` has written the state without it. An `Unsaved` pairing that a head already names is `Removed` after the next open.
- If an open cannot flush the disk, every pairing is unconfirmed and none signs. Call `save`, which tries again. This also helps in a read-only account, although `save` still returns `ReadOnly`, and neither writes nor deletes anything there.

Signing and listing never touch the disk. They and `remove_pairing` work in a read-only account, which refuses `start_pairing` and `finish_pairing`.

### Website index

`Account` can hold an index of the titles and websites of all active items, so that the browser extension gets an answer without opening every item. [The specification](../docs/specs/browser-extension.md#index-of-websites) has the rules.

- After an unlock, call `build_index(max_items)` until it returns 0. Each call reads at most `max_items` more items, so an app can run it on a worker thread and release its own lock on the account between two calls. An app that never calls it has no index and pays nothing for it.
- `match_page(origin, shortcut)` returns at most 20 logins for a page. `search_items(text)` returns at most 20 items whose title or saved host contains the text. Neither can open an item, because neither has access to the disk or to cryptography. To show usernames, open the returned items with `with_item`.
- Before the build is complete, both fail with `IndexNotReady`. They never return a part of the results. A page or a text that can never match gives an empty result at any time.
- The index leaves out an item that the build could not read, and `unread_items` lists it. Call `build_index` again to try once more. It starts with the item that waited longest.
- `add_item`, `update_item`, and `delete_item` update the index at once, also during the build. `save` does not change it, whatever its result is.
- The results are in a `Secret`. The caller wipes them.
- The websites come only from fields of kind 3. A title, a label, or a text that looks like a website never matches a page.

The [Public Suffix List](https://publicsuffix.org/) in [`public_suffix_list/`](public_suffix_list/public_suffix_list.dat) says which hosts belong to one site. It is a fixed copy, and nothing downloads it at runtime. That file and [`public_suffix_rules.blood`](public_suffix_rules.blood), which [`scripts/public-suffix-rules`](../scripts/public-suffix-rules) makes from it, are under the [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/), not under the license of this repository. To update the list, replace the file, run the script, and commit both.

Two results of a save need care:

- After `Failed`, the edits that were not saved did not reach the disk. They are still in memory.
- After `Unconfirmed`, every edit is written, but the save has not finished. Either a power loss can undo the new state, or the new state is durable and a new [pairing](#browser-extension-pairings) still waits. Call `save` again. If `create` ends this way, the account may exist in the accounts directory.

A `for` loop over `fields` works only inside this package, because a `Field` cannot be cloned. Use an index or `view_of()`.

## Choices that the specification leaves open

- **Argon2id** comes from `crypto.awslc`. The archive that it pins by SHA-256 contains the reference library `phc-winner-argon2` `20190702`, commit `62358ba2123abd17fccf2a108a301d4b52c01a7c`. A second binding would link the same code twice. [R-009](../docs/empirical-research.md#r-009-which-argon2id-does-the-vault-core-use) has the evidence.
- **Ed25519 results.** `ed25519_verify` returns `false` for malformed input of any length and never an error. `ed25519_sign` cannot see whether its message has a label, so the caller must make sure of that.
- **X25519 errors.** An all-zero shared secret is `Error.Auth`, the `E_AUTH` of the format. A wrong length is `Error.Backend`, because a decoder must check it before.
- **Every flush** is `F_FULLFSYNC` on macOS. The format allows `fsync` for some of them, but `std` does not offer it there. If a filesystem cannot flush a directory, a save fails.
- **An account with a syncing vault** does not open. An edit here could not write the outbox in the same commit, so it could get lost.
- **An account with an object that this version does not know** does not open either, and the error is `UnsupportedVersion`. The manifest has [four such fields](../docs/specs/vault-format.md#fields-without-an-object-yet), for the use log and the exposed versions of agents, and for the limits and the websites without save offers of the extension. This package writes them empty.
- **An account from before the pairings** opens, and it has no pairings. Opening it does not change its manifest. The first `save` with an edit writes the new form, and an older build then reports a damaged manifest.

These parts follow a proposal that is still open for Guilherme. Each one is in one place, so that the answer can change it:

| Question | What the code assumes | Where |
| --- | --- | --- |
| [F2](../docs/specs/vault-format.md#open-questions-for-guilherme) | Each device has its own account key. | [`keyset.blood`](keyset.blood) |
| F3 | The password belongs to one device. Nothing here tells another device about it. | [`keyset.blood`](keyset.blood) |
| F5 | The Secret Key is in a file. | [`secret_key_store.blood`](secret_key_store.blood) |

F6 is about backups, which do not exist here.

## Limits

- Wiping a secret does not prove that no copy remains. The format lists the [limits of BLOOD](../docs/specs/vault-format.md#secrets-in-memory). On Linux, tests search the memory of their own process. After a lock, they find no planted title, website, signing seed, or name of a pairing. They also find no seed after its pairing was removed or its attempt ended. They are debug builds, and they cannot see registers. On macOS they check nothing and say so.
- `open` does not check or repair the modes of existing files and directories.
- `std` replaces `F_FULLFSYNC` with `fsync` on a filesystem that lacks it, and does not report this.
- The checks for symbolic links look at each directory before its use. They do not stop a process of the same user that swaps a directory at the right moment. The [threat model](../docs/threat-model.md#malware-with-the-users-privileges) excludes such a process.
- The tests have passed on macOS arm64 with BLOOD 0.0.28, and on Linux x86_64 with BLOOD 0.0.28, 0.0.29, and 0.0.30. They have not run on Linux arm64.

## Tests

[`scripts/checks/vault`](../scripts/checks/vault) checks, lints, and tests this package. It then builds [`smoke/`](smoke/main.blood) for release and runs it on a real disk.

| Property | Test |
| --- | --- |
| The bytes match an independent implementation. | [`vector_tests.blood`](vector_tests.blood) runs every case of the 17 vault groups and of `ed25519-verify` in the [test vectors](../docs/specs/test-vectors/README.md). |
| A power loss leaves the old or the new account. | [`crash_tests.blood`](crash_tests.blood) cuts the power before and after every write, flush, rename, and deletion, also during recovery. |
| The parent of each new directory is flushed. The simulated disk cannot show this, so the test records the flushes. | [`crash_tests.blood`](crash_tests.blood) |
| A failed call or a full disk loses no edit. | [`fault_tests.blood`](fault_tests.blood) fails each call of a save. |
| Damage never passes unnoticed. | [`account_tests.blood`](account_tests.blood) flips one bit in every byte of every file, cuts each file at every length, and extends it. |
| Decoders accept only what an encoder writes. | [`property_tests.blood`](property_tests.blood) uses generated, damaged, and random bytes. |
| Wrong secrets, links, modes, and edits follow the rules. | [`account_tests.blood`](account_tests.blood), [`rules_tests.blood`](rules_tests.blood) |
| Websites match as the rules say, and two sites never match. (BX-01) | [`match_reference_tests.blood`](match_reference_tests.blood) compares 100,000 generated origins and matches with a [second implementation](../scripts/website-match-cases), which uses the URL parser of Node. [`website_tests.blood`](website_tests.blood) has the cases of the specification. |
| A website field holds exactly one canonical origin and one mode, and every other value has the error of the format. | [`website_field_tests.blood`](website_field_tests.blood) checks each rule byte by byte, and [`property_tests.blood`](property_tests.blood) uses generated, damaged, and random values. |
| After a lock, no title and no website is in memory. (BX-24) | [`website_index_tests.blood`](website_index_tests.blood) searches the memory of the process for planted text, before and after `Account.lock`. |
| Pairings follow the rules, also after a failed or unconfirmed save, in a read-only account, and next to damaged ones. | [`pairing_tests.blood`](pairing_tests.blood) uses the public API. The crash and fault tests add and remove a pairing in each save. (BX-22) |
| A pairing that was reported as failed or removed never signs after another open, whatever call of the disk fails, and also if the account is locked before the disk works again. Every later cleanup finishes. (BX-22) | [`pairing_recovery_tests.blood`](pairing_recovery_tests.blood) fails each call, with and without a power loss. [`pairing_model_tests.blood`](pairing_model_tests.blood) runs 4,700 random sessions, and compares each open with what the account reported. |
| A manifest with a field that this package does not know stops the open, and no file changes. An account from before the pairings opens and keeps its content. | [`pairing_tests.blood`](pairing_tests.blood) |
| The list never hides a doubt about a pairing, also if a disk stays broken over several opens. | [`pairing_matrix_tests.blood`](pairing_matrix_tests.blood) tries every short combination of edits, broken disks, opens, and power losses, also in a read-only account. |
| Signing, the list, and the next open agree about every pairing in every stage. | [`pairing_state_tests.blood`](pairing_state_tests.blood) checks the one table that decides this, and [`pairing_model_tests.blood`](pairing_model_tests.blood) compares the list with the next open, also on a disk that refuses single block files. |
| No signing seed stays in memory after a removal, an ended attempt, or a lock. | [`pairing_tests.blood`](pairing_tests.blood) searches the memory of the process for planted seeds. |
| The index answers within the limit of EB-23. | [`index_measurement_tests.blood`](index_measurement_tests.blood) prints the times of a small account. [R-016](../docs/empirical-research.md#r-016-do-stored-websites-keep-the-index-within-5-ms) has the numbers for 5,000 logins. |
| The index gives the same results as a pass through all items, after every edit and every result of a save. (BX-24) | [`website_index_tests.blood`](website_index_tests.blood) runs random sequences of edits. |
| AES-256-GCM, Ed25519, X25519, and Argon2id are correct. | [`wycheproof_tests.blood`](wycheproof_tests.blood), the vectors of RFC 8032 and RFC 7748 in [`crypto_tests.blood`](crypto_tests.blood), and the RFC 9106 vector in [`argon2_rfc/`](argon2_rfc/rfc9106_tests.blood) |
| `Native` makes its own Ed25519 checks. | [`crypto_tests.blood`](crypto_tests.blood) puts a provider behind it that accepts every signature. |

The crash tests also run against commits that are wrong on purpose. One never flushes a file, one never flushes a directory, and one cleans up too early. Each must fail.
