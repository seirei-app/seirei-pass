# TLA+ model of the sync protocol

This directory holds a TLA+ model of the [sync protocol](../../docs/specs/sync-protocol.md) and the runs that check it with TLC. TLC visits every state that the model can reach within its [bounds](#bounds).

The model covers the design, not the code in this repository. It says nothing about code that differs from it.

- [Run the check](#run-the-check)
- [Files](#files)
- [What is modeled](#what-is-modeled)
- [Which property checks which invariant](#which-property-checks-which-invariant)
- [What the model changed in the specification](#what-the-model-changed-in-the-specification)
- [Bounds](#bounds)
- [Abstractions](#abstractions)
- [What is not covered](#what-is-not-covered)
- [Results](#results)
- [Change the model](#change-the-model)

## Run the check

You need Java 11 or later, on `PATH`, in `JAVA_HOME`, or from Homebrew (`brew install openjdk@21`).

```sh
scripts/checks/tla                  # every run
scripts/checks/tla honest inv-13    # only the named runs
```

`scripts/check` runs the first command as one of the merge checks. The script downloads TLA+ tools 1.7.4 to `~/.cache/seirei-pass`, or to the same folder under `XDG_CACHE_HOME`. It checks the SHA-256 of the file before every use. It keeps TLC's output in a temporary directory, and it prints the end of TLC's log for each run that fails.

Version 1.7.4 is pinned because release 1.8.0 shares its download with a rolling build. Older versions can [miss a liveness error](https://github.com/tlaplus/tlaplus/issues/971) when they use more than one worker.

## Files

| File | Content |
| --- | --- |
| [`Merge.tla`](Merge.tla) | The merge rules M1 to M5 and the hybrid logical clock, without state |
| [`MergeOrder.tla`](MergeOrder.tla) | Every small version graph, merged in every order |
| [`Sync.tla`](Sync.tla) | The devices, the two servers, the network, the adversary, and the properties |
| `*.cfg` | One set of bounds each. The comment at the top says what the config is for. |
| [`runs.txt`](runs.txt) | Every run, with the rule that it removes and the result that it must have |

## What is modeled

- **Honest devices** edit, sign, send, fetch, verify, merge, crash, and freeze by the rules of the specification.
- **A hostile server** offers any device any operation that was ever sent, claims any older head, and delivers any statement that a device could have signed. It can also invent a statement in the name of a device that the client does not know. This covers dropping, reordering, replaying, rolling back, forking, and withholding revocations. The model does not filter these offers. Only the client's checks do.
- **An honest server** commits an operation with an atomic compare-and-swap on the head. Requests and replies can be late, repeated, or lost. Each reply carries every statement that the server accepted for a head up to that reply, also from revoked devices. The specification lets the server send fewer.
- **A client** keeps the statements that it cannot check yet, with one limit for each known device and one limit for all unknown devices together.
- **An adversary with a member's signing key** works with the hostile server. The adversary signs data operations or device changes on top of any operation.
- **Device changes** need an approval that covers one exact change. Another member that verifies the change stores a notice in the same write.
- **Recovery** starts after every device is lost. A new device opens a backup file and starts a new log.

This is the life of one device. `Incomplete` has no field of its own in the model. It means that the device keeps a statement that it cannot check yet, or that it ever dropped one of an unknown device. The operator `ShowsCurrent` decides this.

```mermaid
stateDiagram-v2
    [*] --> Out
    Out --> Current: Join, an approver verified its own device_add
    Out --> Current: Restore, every device is lost, new vault ID

    state "Live and syncing" as Live {
        Current --> Current: EditSome, SendChange, ProcessSome, DeliverSomeOperation
        Current --> Signed: ApproveSome, the master password covers this exact change
        Signed --> Current: the head moved, the log now contains the change
        Signed --> Approved: the head moved, same change and same members
        Approved --> Signed: SignAgain, no new prompt
        Signed --> Current: the head moved and the change differs, or Cancel before it is sent
        Approved --> Current: Cancel or Crash, the approval is gone
        Current --> Incomplete: a statement above the verified head, or by an unknown device
        Incomplete --> Current: every kept statement was checked, and none of an unknown device was ever dropped
    }

    Live --> Frozen: rollback, fork, or invalid log
    Frozen --> Live: Resume, no kept evidence contradicts the log
    Live --> Revoked: its own log contains its revocation
    Live --> Lost: Lose
    Frozen --> Lost: Lose
    Lost --> [*]
```

A frozen device still accepts local edits. A device that never sees its revocation stays in `Live` and cannot tell.

## Which property checks which invariant

The [specification](../../docs/specs/sync-protocol.md#invariants-for-the-tla-model) defines the invariants. Each property holds in every passing run whose config lists it. Each one also fails, as intended, when a run removes the rule in the last column. `scripts/checks/tla` fails if one of those runs stops failing.

| Invariant | Property | Checked with | Removed rule, and run |
| --- | --- | --- | --- |
| INV-1, no accepted rollback | `NoAcceptedRollback` | Both servers | `accept-only-extensions`, `inv-01` |
| INV-2, fork detected, part (a) | `ForkDetected` | Hostile | `keep-statements-above-head`, `inv-02`. `freeze-on-bad-operation`, `inv-02-operation`. `compare-statements-with-log`, `inv-02-log`. `keep-lowest-statements`, `inv-02-lowest`. `evidence-keeps-frozen`, `inv-02-resume`. `check-revoked-signers`, `finding-signer`. `keep-unknown-signers`, `finding-late-member`. `compare-earlier-statements`, `finding-late-seq`. |
| INV-2, part (b) | `NoCurrentOnFork` | Hostile | `use-bad-responses`, `inv-02-discard`. `keep-unapplied-operations`, `inv-02-frozen`. `warn-about-unknown-signers`, `finding-ever-member`. `keep-highest-statement`, `finding-full` and `finding-full-two`. `remember-dropped-unknown`, `finding-late-full`. `compare-signatures-of-copies`, `finding-late-copy`. |
| INV-3, forks never join | `ForksNeverJoin` | Both servers | `check-prev-hash`, `inv-03` |
| INV-4, convergence | `Convergence` | Both servers | `merge-own-from-log`, `inv-04` |
| INV-5, order independence | `OrderIndependence` | `MergeOrder` | `replace-only-parents`, `inv-05` |
| INV-6, no silent loss | `NoSilentLoss` | `MergeOrder`, both servers | `replace-only-parents`, `inv-06` and `inv-06-sync`. `ignore-parents-of-other-items`, `inv-06-items`. `keep-orphans`, `inv-06-orphans`. |
| INV-7, a deletion never hides an edit | `DeletionNeverHidesEdit` | `MergeOrder` | `edit-beats-deletion`, `inv-07` |
| INV-8, authentic operations | `AuthenticOperations` | Both servers | `author-is-member`, `inv-08` |
| INV-9, revocation is final | `RevocationIsFinal` | Both servers | `revocation-removes-members`, `inv-09` |
| INV-10, new data uses the new key | `NewDataUsesNewKey` | Both servers | `encrypt-again`, `inv-10` |
| INV-11, no doubled change | `NoDoubledChange` | `MergeOrder`, both servers | `drop-logged-changes`, `inv-11`. `skip-known-changes`, `inv-11-merge`. |
| INV-12, one winner | `OneWinner` | Honest | `compare-and-swap`, `inv-12` |
| INV-13, no false alarm | `NoFalseAlarm` | Honest | `discard-late-replies`, `inv-13`. `server-checks-statements`, `inv-13-statement`. `check-signature-first`, `inv-13-unchecked`. `discard-wrong-signatures`, `inv-13-signature`. |
| INV-14, outbox safety | `OutboxSafety` | Both servers | `store-before-use`, `inv-14`. `replace-only-oversized`, `inv-14-size`. |
| INV-15, no unannounced device change | `NoUnannouncedDeviceChange` | Both servers | `notice-in-same-write`, `inv-15` |
| INV-16, approved changes only | `ApprovedChangesOnly` | Both servers | `require-approval`, `inv-16`. `approval-covers-one-change`, `inv-16-bound`. |
| INV-17, recovery starts apart | `RecoveryStartsApart` | Hostile | `restore-starts-new-log`, `inv-17` |
| Liveness | `EventuallySynced` | Honest | `sign-again`, `live`. `send-past-oversized`, `live-blocked`. |

INV-2 and INV-14 need to know what a device received and what its user saved. The actions of the server and of the user record this in the fields `heard` and `saved`. No client rule reads or writes them, so a wrong client cannot hide its mistake. Each entry of `heard` also says whether the specification makes the client keep it. The model computes this without the operators of the client.

INV-13 now depends on statements of revoked devices too. In `honest`, a client receives the statements of a device after its own log revoked that device. In `honest-thief`, someone with the key of a revoked device also signs statements about operations that lost the race for their place in the log. The server rejects those, because the hash is not in its log. `inv-13-statement` removes that check, and a client then freezes. In `honest-invented`, the server keeps the log correctly but also delivers statements with a wrong signature. They leave a client Incomplete until its log adds the device, and they never freeze it.

`ClockMovesForward` checks the hybrid logical clock for every pair of small clock values.

Two more runs show the limits that the specification accepts. TLC reaches a hidden fork between two devices that are both Current (HS-04, `hs-04`). It also reaches a device that is Current, has no notice of a revocation, and accepted a later operation of the revoked device (HS-19, `hs-19`).

### Liveness

The specification promises progress only with an honest server, fair scheduling, and an end to new edits. The model says this with fairness conditions:

- Weak fairness on sending, signing again, fetching, and committing. A step that stays possible happens at some point.
- Strong fairness on processing a reply, because a crash or a timeout can remove a reply again and again. A client that receives replies again and again processes one at some point.
- No fairness on users, crashes, or lost replies.

Bounds on edits and approvals end the new work. The runs use no symmetry and no state constraint, because both can hide a liveness error. The property covers devices that joined. It does not cover an enrollment that stopped before the new device joined.

## What the model changed in the specification

The first version of the model found six ways in which INV-2, INV-14, and the liveness property did not hold as written. [R-002](../../docs/empirical-research.md#r-002-does-the-sync-protocol-keep-its-promises-in-a-bounded-model) records them. The specification now has these fixes, and the main runs check its text without exceptions of their own.

Each run in this table must fail. A run either removes the new rule or checks the earlier wording with every rule on. If someone undoes a fix, the passing run in the last column fails as well.

| Finding | Fix | Runs that must fail | Passing run |
| --- | --- | --- | --- |
| A client ignored a statement of a device that its log revoked. | It checks the statements of every device that its log ever added. | `finding-signer` | `statements-revoked`. No false alarm: `honest`, `honest-thief`. |
| A client cannot verify a signer that joined only on the other branch. | INV-2 (a) covers only signers that the client's log added. By INV-2 (b), the client shows Incomplete and never Current. | `finding-ever-member`. Earlier wording: `wording-signer`. | `statements-revoked` |
| A client ignored a statement whose signer it added later. | It keeps the statement, and checks it when its log adds the signer. A wrong signature cannot push it out. If it has no room, it stays Incomplete. | `finding-late-member`, `finding-late-seq`, `finding-late-copy`, `finding-late-full` | `statements-late`, `statements-earlier`, `statements-unknown` |
| A client without room dropped the only evidence. | It always keeps the statement with the highest `seq`, and it is Incomplete until it has compared that one. | `finding-full`, `finding-full-two`, `inv-02-lowest`. Earlier wording: `wording-full`. | `statements-full`, `statements-two` |
| INV-14 did not allow for a change that is too large and that the user edits again. | INV-14 names this case. | Earlier wording: `finding-outbox` | `hostile-conflicts` |
| The liveness property promised an empty outbox. | The outbox can hold changes that are too large. | Earlier wording: `finding-liveness` | `liveness-edits`, `liveness-blocked` |

## Bounds

Every bound is a condition on an action, so TLC explores each bounded model completely.

| Quantity | Bound |
| --- | --- |
| Messages from the hostile server to a frozen client | Only in `HostileFrozen.cfg`. In the other runs, a frozen client receives nothing until the user lets it continue. |
| Devices | 3 founders, 1 device to enroll, 1 device to restore |
| Edits | 3 at most in one run |
| Approvals | 2 at most |
| Operations by the adversary | 1 |
| Key rotations that revoke nobody | 1 |
| Items | 1 in `Sync`, 2 in `MergeOrder` |
| Versions in one graph | 3 with missing and foreign parents, 4 without them |
| Statements that a client keeps for each known device | 64, which these runs never reach, 1 in `StatementsFull.cfg`, or 2 in `StatementsFullTwo.cfg` |
| Statements that a client keeps for all unknown devices together | 64, which these runs never reach, or 1 in `StatementsUnknownFull.cfg`. The specification says 1,024. |

No run uses every bound at once. Each config combines the few that matter for its scenario. An error that needs more devices, edits, or approvals than these is not found.

## Abstractions

| Abstraction | Why it is acceptable |
| --- | --- |
| A client is Incomplete as soon as it keeps a statement. | The specification lets it show progress until the fetch ends. It never lets it show Current. |
| The server invents statements only in the name of a device that can still join, and at most one at a time for each client. A hostile server copies a real statement and changes the signature. | An invented device that never joins has the same effect as this one before it joins. |
| The limits are 1 or 2 instead of 64 and 1,024. | The rules for a full store are the same for every limit. TLC checks only these small ones. |
| An operation contains the previous operation instead of its hash. | The specification asks for perfect hashes. Two operations are then equal exactly when their histories are equal. |
| `sent` never shrinks. | A message that can arrive at any later time, or never, covers loss, delay, repetition, and reordering. |
| A page and an append hold one operation. | A client that checks a longer page passes through the same states one by one. This needs two rules. A client uses the valid operations of a bad response, and it keeps the operations of a reply that freezes it. `inv-02-discard` and `inv-02-frozen` remove them. A hostile server can stop a page anywhere. |
| A crash removes only the approval and the pending reply. | VF-6 makes each durable change one atomic write. A crash between two writes is a crash between two steps. |
| Signing, storing, and sending a data operation are one step. | The operation is a function of the log and the outbox, so a stored batch that was not sent holds no more information than the outbox. |
| The founders share one first operation. | Their enrollment is over before the model starts. |
| Enrollment, approval, and restore are one step each. | The specification asks for this. |
| Payloads that the adversary signs do not decrypt. | This exercises the rule that clients skip them. |
| The wall clock stands still in `Sync`. | Equal timestamps are then common. Merging never depends on the timestamp, and `MergeOrder` covers different ones. |
| `inv-12` commits against any operation that was once the head. | This is a server that checks the head and later writes without comparing again. |

## What is not covered

- Bad or missing key packages, and the status Incomplete that they cause.
- An approval that covers several vaults.
- "Start a new log" after a fork. The model has the other new log, the one after a restore.
- A server that loses data and gets it back from a client (HS-17). The model has the rollback, the freeze, and one action for both ways to continue, because they have the same condition about evidence.
- False statements that a member or the holder of its key signs and a hostile server delivers. They can freeze a client or keep it Incomplete. INV-2 (b) needs a correct signer for the statements that a client drops.
- Change sets by an adversary that do decrypt.
- M6, `omitted` bodies, sessions, size limits other than a version that is too large, the last seen list, the direct comparison, and dismissing a notice.
- Cryptography, metadata, and the steps inside an enrollment. The [threat model](../../docs/threat-model.md#how-to-check-these-properties) assigns these to other methods.

## Results

All 70 runs gave the expected result on 30 December 2026, on a MacBook with an Apple M4 Max (14 cores), OpenJDK 21.0.13.1, and TLA+ tools 1.7.4. The complete check took less than two minutes.

These runs keep every rule and explore every state within their bounds. Each used 4 workers, next to at most two others.

| Run | States generated | Distinct states | Depth | Seconds |
| --- | ---: | ---: | ---: | ---: |
| `statements-unknown` | 1,440,012 | 198,293 | 25 | 29 |
| `honest` | 1,104,736 | 183,184 | 31 | 27 |
| `statements-revoked` | 977,562 | 103,960 | 21 | 18 |
| `hostile-thief` | 1,055,946 | 160,289 | 24 | 24 |
| `hostile-approvals` | 1,158,587 | 105,597 | 21 | 22 |
| `liveness-edits` | 157,129 | 30,424 | 26 | 21 |
| `recovery` | 883,535 | 147,190 | 28 | 20 |
| `hostile-key-copy` | 952,568 | 102,190 | 19 | 17 |
| `statements-earlier` | 659,353 | 96,415 | 24 | 12 |
| `statements-late` | 727,818 | 104,912 | 24 | 14 |
| `hostile-conflicts` | 697,485 | 130,814 | 19 | 12 |
| `merge-order-deep` | 4,276,224 | 1,064,960 | 5 | 11 |
| `hostile-edits` | 474,969 | 64,313 | 17 | 8 |
| `hostile-frozen` | 254,693 | 22,238 | 21 | 3 |
| `statements-full` | 250,855 | 41,156 | 22 | 5 |
| `statements-two` | 177,593 | 23,679 | 24 | 4 |
| `honest-invented` | 14,242 | 3,160 | 20 | 0 |
| `liveness` | 26,285 | 4,922 | 21 | 3 |
| `honest-rotation` | 136,829 | 26,547 | 26 | 3 |
| `merge-order` | 802,816 | 262,144 | 4 | 2 |
| `honest-thief` | 70,300 | 14,501 | 26 | 2 |
| `liveness-blocked` | 15,943 | 4,482 | 22 | 2 |

The state counts and the depth are the same in every run of the check. The times depend on the computer.

Each of the other 48 runs must find a counterexample. TLC searches in breadth-first order with one worker, so each counterexample of a safety property is a shortest one. This table gives the length in states:

| Runs | Length of each counterexample |
| --- | --- |
| One rule removed | `inv-01` 5, `inv-02` 8, `inv-02-operation` 8, `inv-02-log` 8, `inv-02-discard` 8, `inv-02-resume` 9, `inv-02-frozen` 10, `inv-02-lowest` 13, `inv-03` 9, `inv-04` 6, `inv-05` 4, `inv-06` 3, `inv-06-sync` 7, `inv-06-items` 3, `inv-06-orphans` 1, `inv-07` 3, `inv-08` 6, `inv-09` 6, `inv-10` 7, `inv-11` 6, `inv-11-merge` 3, `inv-12` 7, `inv-13` 14, `inv-13-statement` 7, `inv-13-unchecked` 9, `inv-13-signature` 9, `inv-14` 3, `inv-14-size` 3, `inv-15` 4, `inv-16` 2, `inv-16-bound` 6, `inv-17` 5, `live` 11, `live-blocked` 11 |
| Accepted limits | `hs-04` 7, `hs-19` 6 |
| A finding, with its rule removed | `finding-signer` 8, `finding-ever-member` 9, `finding-late-member` 12, `finding-late-seq` 12, `finding-late-copy` 13, `finding-late-full` 13, `finding-full` 13, `finding-full-two` 15 |
| Earlier wording | `wording-signer` 9, `wording-full` 11, `finding-outbox` 3, `finding-liveness` 4 |

## Change the model

When the specification changes, change the model in the same pull request:

1. Find the operator for the changed rule. The comments in `Sync.tla` use the names and IDs of the specification.
2. If a new rule protects an invariant, guard it with `Rule("name")` and add a run to `runs.txt` that removes it.
3. Run `scripts/checks/tla`.
4. If a run with every rule fails, read TLC's trace first. It is either an error in the model or a finding about the protocol. Do not weaken the property to make the run pass.
5. Update the tables on this page.

Each config has the line `Broken = "none"` once, and the line `\* PROPERTIES` before its list of properties. The script replaces both when a run removes a rule.
