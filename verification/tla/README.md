# TLA+ model of the sync protocol

This directory holds a TLA+ model of the [sync protocol](../../docs/specs/sync-protocol.md) and the runs that check it with TLC. TLC visits every state that the model can reach within its [bounds](#bounds).

The model covers the design. No code exists yet, and the model says nothing about code that differs from it.

- [Run the check](#run-the-check)
- [Files](#files)
- [What is modeled](#what-is-modeled)
- [Which property checks which invariant](#which-property-checks-which-invariant)
- [Spec sentences that do not hold as written](#spec-sentences-that-do-not-hold-as-written)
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
- **A hostile server** offers any device any operation that was ever sent, claims any older head, and delivers any statement that a device could have signed. This covers dropping, reordering, replaying, rolling back, forking, and withholding revocations. The model does not filter these offers. Only the client's checks do.
- **An honest server** commits an operation with an atomic compare-and-swap on the head. Requests and replies can be late, repeated, or lost.
- **An adversary with a member's signing key** works with the hostile server. The adversary signs data operations or device changes on top of any operation.
- **Device changes** need an approval that covers one exact change. Another member that verifies the change stores a notice in the same write.
- **Recovery** starts after every device is lost. A new device opens a backup file and starts a new log.

This is the life of one device. `Incomplete` has no field of its own in the model. It means that the device keeps a statement that its log has not reached.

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
        Current --> Incomplete: a statement above the verified head
        Incomplete --> Current: the log reaches it and the hashes match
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
| INV-2, fork detected | `ForkDetected`, narrower than the text, see [below](#spec-sentences-that-do-not-hold-as-written) | Hostile | `keep-statements-above-head`, `inv-02` |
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
| INV-13, no false alarm | `NoFalseAlarm` | Honest | `discard-late-replies`, `inv-13` |
| INV-14, outbox safety | `OutboxSafety`, wider than the text, see [below](#spec-sentences-that-do-not-hold-as-written) | Both servers | `store-before-use`, `inv-14` |
| INV-15, no unannounced device change | `NoUnannouncedDeviceChange` | Both servers | `notice-in-same-write`, `inv-15` |
| INV-16, approved changes only | `ApprovedChangesOnly` | Both servers | `require-approval`, `inv-16`. `approval-covers-one-change`, `inv-16-bound`. |
| INV-17, recovery starts apart | `RecoveryStartsApart` | Hostile | `restore-starts-new-log`, `inv-17` |
| Liveness | `EventuallySynced`, see [below](#spec-sentences-that-do-not-hold-as-written) | Honest | `sign-again`, `live` |

`ClockMovesForward` checks the hybrid logical clock for every pair of small clock values.

Two more runs show the limits that the specification accepts. TLC reaches a hidden fork between two devices that are both Current (HS-04, `hs-04`). It also reaches a device that is Current, has no notice of a revocation, and accepted a later operation of the revoked device (HS-19, `hs-19`).

### Liveness

The specification promises progress only with an honest server, fair scheduling, and an end to new edits. The model says this with fairness conditions:

- Weak fairness on sending, signing again, fetching, and committing. A step that stays possible happens at some point.
- Strong fairness on processing a reply, because a crash or a timeout can remove a reply again and again. A client that receives replies again and again processes one at some point.
- No fairness on users, crashes, or lost replies.

Bounds on edits and approvals end the new work. The runs use no symmetry and no state constraint, because both can hide a liveness error. The property covers devices that joined. It does not cover an enrollment that stopped before the new device joined.

## Spec sentences that do not hold as written

TLC found four sentences that are too strong. No rule is removed in these runs. The specification is unchanged, and each `finding-*` run must keep failing until it changes.

| Sentence | Why it fails | Run |
| --- | --- | --- |
| INV-2, fork detected | The client checks statements "from a member". It ignores a statement about another branch if its own log revoked the signer. | `finding-signer` |
| INV-2, fork detected | If the client also checks revoked signers, a signer that joined on the other branch is still unknown to it. | `finding-ever-member` |
| INV-2, fork detected | A client whose space for statements is full drops new ones. The dropped one can be the only evidence. | `finding-full` |
| INV-14, outbox safety | The [merge rules](../../docs/specs/sync-protocol.md#merge-rules) remove a version that is too large to send when the user edits the item again. | `finding-outbox` |
| Liveness | A version that is too large to send stays in the outbox. | `finding-liveness` |

The main runs check the strongest form that we found to hold:

- `ForkDetected` covers operations, and statements that the specification tells the client to check and that the client had room to keep.
- `OutboxSafety` counts a version that was too large as kept when a later version of the same user took its place.
- `EventuallySynced` lets an outbox hold only versions that are too large.

`statements-ever` checks a possible repair, in which a client also checks statements from devices that its log revoked.

## Bounds

Every bound is a condition on an action, so TLC explores each bounded model completely.

| Quantity | Bound |
| --- | --- |
| Devices | 3 founders, 1 device to enroll, 1 device to restore |
| Edits | 3 at most in one run |
| Approvals | 2 at most |
| Operations by the adversary | 1 |
| Key rotations that revoke nobody | 1 |
| Items | 1 in `Sync`, 2 in `MergeOrder` |
| Versions in one graph | 3 with missing and foreign parents, 4 without them |
| Statements that a client keeps per device | 64, which these runs never reach, or 1 in `StatementsFull.cfg` |

No run uses every bound at once. Each config combines the few that matter for its scenario. An error that needs more devices, edits, or approvals than these is not found.

## Abstractions

| Abstraction | Why it is acceptable |
| --- | --- |
| An operation contains the previous operation instead of its hash. | The specification asks for perfect hashes. Two operations are then equal exactly when their histories are equal. |
| `sent` never shrinks. | A message that can arrive at any later time, or never, covers loss, delay, repetition, and reordering. |
| A page and an append hold one operation. | A client that checks a longer page passes through the same states one by one. A hostile server can stop a page anywhere. |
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
- A server that loses data and gets it back from a client (HS-17). The model has only the rollback, the freeze, and the resume.
- False head statements by an adversary, and change sets by an adversary that do decrypt.
- M6, `omitted` bodies, sessions, size limits other than a version that is too large, the last seen list, the direct comparison, and dismissing a notice.
- Cryptography, metadata, and the steps inside an enrollment. The [threat model](../../docs/threat-model.md#how-to-check-these-properties) assigns these to other methods.

## Results

RESULTS

## Change the model

When the specification changes, change the model in the same pull request:

1. Find the operator for the changed rule. The comments in `Sync.tla` use the names and IDs of the specification.
2. If a new rule protects an invariant, guard it with `Rule("name")` and add a run to `runs.txt` that removes it.
3. Run `scripts/checks/tla`.
4. If a run with every rule fails, read TLC's trace first. It is either an error in the model or a finding about the protocol. Do not weaken the property to make the run pass.
5. Update the tables on this page.

Each config has the line `Broken = "none"` once, and the line `\* PROPERTIES` before its list of properties. The script replaces both when a run removes a rule.
