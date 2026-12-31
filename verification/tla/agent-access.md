# TLA+ models of agent access

Two models check the [agent access specification](../../docs/specs/agent-access.md). They are separate from the [model of the sync protocol](README.md), and the same script runs them:

```sh
scripts/checks/tla                       # every run, also those of the sync protocol
scripts/checks/tla agent-server ag-inv-2 # only the named runs
```

The models cover the design. They say nothing about code that differs from them.

| File | Content |
| --- | --- |
| [`AgentAccess.tla`](AgentAccess.tla) | Devices that publish bundles, agents that try to read more, a stolen device, and a hostile server |
| [`AgentAudit.tla`](AgentAudit.tla) | Use records, the server's list, and checkpoints in the operation log |

## What is modeled

- **Every agent is malicious** in the properties about reading. It keeps every bundle that anyone ever made for its key. `Readable` computes what it can decrypt.
- **A hostile server** hides any later part of the log from any device or agent, for as long as it likes. It offers an agent any bundle that ever existed. In `AgentFork.cfg`, it also accepts an edit from a device that is behind, on a branch that nobody else sees.
- **A thief** has the signing key of device 3. The thief adds agents, widens scopes, and signs bundles with invented secrets and any claimed position.
- **The honest client** verifies the log step by step, and accepts or rejects bundles.
- **People** edit items, add agents, change scopes, and revoke agents and devices, in any order within the bounds.
- **In the audit model,** the server shows each device any list of the records that exist, in any order. In `AgentAuditThief.cfg`, a thief with the token also signs a false record. In `AgentRecord.cfg`, a client can crash between writing a record, flushing it, and releasing the secret.

Devices publish everything that they may, at every step. A device that publishes less gives an adversary less, so this is the worst case, and it needs far fewer states.

## Which run checks which invariant

Each invariant holds in every passing run whose config lists it. Each run in the last column removes one rule and must fail.

| Invariant | Property | Removed rule, and run |
| --- | --- | --- |
| AG-INV-1, scope | `ScopeIsEnforced` | `seal-only-scope`, `ag-inv-1-policy`: the bundle holds the whole vault, and only the client filters. `no-vault-key-for-agents`, `ag-inv-1-vault-key`: the agent gets the vault key. |
| AG-INV-2, revocation | `RevocationEndsReading` | `stop-sealing-after-revocation`, `ag-inv-2`: a revocation without rotation, so devices keep sealing to the agent. `no-vault-key-for-agents`, `ag-inv-2-vault-key`. `publish-from-log-only`, `ag-inv-2-outbox`: a server bundle holds unsent edits. `revoked-agent-never-returns`, `ag-inv-2-return`. |
| AG-INV-3, narrowing | `NarrowingEndsReading` | `use-newest-scope`, `ag-inv-3` |
| AG-INV-4, known scope | `SealedOnlyWithinKnownScope` | `stop-sealing-after-revocation`, `ag-inv-4` |
| AG-INV-5, stolen device | `StolenDeviceLeavesNoAgent` | `revoke-agents-of-revoked-device`, `ag-inv-5`. `revoke-agents-that-it-changed`, `ag-inv-5-changed`: only the agents that the device added first are revoked. `recompute-agents-on-retry`, `ag-inv-5-retry`: a retry keeps the list of agents that the person first saw. |
| AG-INV-6, authentic bundles | `HeldBundleIsFromMember` | `check-publisher-at-head`, `ag-inv-6`: the client checks membership at the position that the bundle claims. `recheck-held-bundle`, `ag-inv-6-held`. |
| AG-INV-7, no rollback | `NoBundleRollback` | `client-remembers-position`, `ag-inv-7`. `position-outlives-bundle`, `ag-inv-7-dropped`: the client forgets the position when it drops a bundle. |
| AG-INV-8, recorded use | `ReleaseIsRecorded` | `record-before-release`, `ag-inv-8` |
| AG-INV-9, kept records | `CheckpointedRecordsStay` | `compare-with-checkpoints`, `ag-inv-9` |
| AG-INV-10, visible gaps | `MissingRecordsShow` | `show-gaps`, `ag-inv-10`. `check-previous-hash`, `ag-inv-10-false`: a thief fills the gap that the server made. |
| AG-INV-11, growing list | `UseLogOnlyGrows` | `extend-own-list`, `ag-inv-11` |
| AG-INV-12, visible copies | `CopiesShow` | `show-copies`, `ag-inv-12` |

Four runs keep every rule and must reach a state that the specification accepts:

- `ag-limit-local`: with a local store, an unsent edit reaches an agent that another device has revoked.
- `ag-limit-fork`: a hostile server puts a device on its own branch, and a revoked agent reads an edit from there. `RevocationEndsReading` still holds in this config, because the edit is not in the main log. It does not cover a fork.
- `ag-limit-old`: a revoked agent still reads a version that nobody has replaced.
- `ag-limit-tail`: the server hides the newest use records, and the device shows a complete log.

Three more runs must reach a useful state. Without them, the rules could hold because nobody can read anything:

- `ag-read-possible`: an agent reads a version that is newer than the revocation of another agent.
- `ag-accept-possible`: a client accepts a bundle after the revocation of a stolen device.
- `ag-audit-possible`: a device shows a complete use log with a checkpoint.

## Bounds

| Config | Devices | Agents | Items | Edits | Agent and device changes | Forged bundles |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `AgentServer.cfg` | 2 honest | 1 | 2 | 2 | 3 | 0 |
| `AgentPair.cfg` | 2 honest | 2 | 2 | 1 | 3 | 0 |
| `AgentLocal.cfg` | 2 honest, each with a local store | 1 | 2 | 2 | 2 | 0 |
| `AgentFork.cfg` | 2 honest | 1 | 2 | 1 | 3 | 0 |
| `AgentThief.cfg` | 1 honest, 1 stolen | 1 | 2 | 1 | 3 | 1 |

`AgentAudit.cfg` has 2 installations, 2 devices, 3 records, and 2 checkpoints. `AgentAuditThief.cfg` has 1 installation, 2 devices, 2 records, 1 false record, and 2 checkpoints. `AgentRecord.cfg` has 2 installations and 3 records. An error that needs more than these bounds is not found.

## Abstractions

| Abstraction | Why it is acceptable |
| --- | --- |
| Only `AgentFork.cfg` has a fork, and only edits go on the hidden branch. | `Sync.tla` covers how devices detect a fork. The specification stops a device from publishing by itself once it is Frozen. |
| Cryptography is perfect. A bundle is a record with the agent that can open it. | The vault format chose the primitives. The [threat model](../../docs/threat-model.md#how-to-check-these-properties) assigns key secrecy to ProVerif or Tamarin. |
| The revocation of a device and of its agents is one operation. | The specification puts both in one batch, with the agents first. |
| Two edits never conflict. The later one wins. | A bundle holds the displayed version. `Merge.tla` covers which one that is. |
| A checkpoint holds the list instead of its hash. | Hashes are perfect. |
| No record is ever deleted. | A receiver that [deletes an old record](../../docs/specs/agent-access.md#delete-old-records) keeps its place, its hash, the hash of the record before it, its chain, and its number. The modeled checks use nothing else. A device that never had the record does not call the log complete. |
| A record that the server hides, one that got lost, and one that is still in a spool are the same. | A device cannot tell them apart. |

## What is not covered

- When a receiver may delete an old use record, and what the app shows for it.
- Expiry, rate limits, the offline limit, and every other rule that only the client or an honest server enforces.
- The master password for each change. INV-16 in `Sync.tla` covers the same rule for device changes.
- A change of an agent that two devices make at the same time, and a revocation that waits for a connection.
- A person who keeps an agent that a stolen device changed.
- A client with no stored state. It can accept an older bundle, as the specification says.
- False checkpoints by a stolen device, and the choice of a person to set one aside.
- A thief who signs false use records in a chain of its own.
- What an agent does with a secret in its scope. No model of this protocol can cover that.
