# Agent access

- Version: 1
- Status: Draft. Nothing implements this page yet.

This page specifies how an AI agent or an automated job reads chosen items of a Seirei Pass vault. It covers the agent's keys, its token, its scope, revocation, and the audit logs. The [command-line client](cli.md) has its own page.

[Issue #27](https://github.com/seirei-app/seirei-pass/issues/27) records what Guilherme decided:

- Seirei Pass gets a command-line client, `seirei`, for agents and automation.
- The client never writes a plaintext secret to disk.
- Each agent has its own key and a scoped token. A person can revoke it, and an audit log exists.

[Issue #30](https://github.com/seirei-app/seirei-pass/issues/30) records that he accepted the defaults of version 1 on 2026-12-31. [Decisions](#decisions) lists them with their reasons, and the rules on this page apply them.

- [Summary](#summary)
- [What this design does not protect](#what-this-design-does-not-protect)
- [Agent identity](#agent-identity)
- [Scope](#scope)
- [Bundles](#bundles)
- [How an agent gets its bundle](#how-an-agent-gets-its-bundle)
- [Create, change, and revoke an agent](#create-change-and-revoke-an-agent)
- [What a leaked token can still read](#what-a-leaked-token-can-still-read)
- [Expiry and rate limits](#expiry-and-rate-limits)
- [Audit logs](#audit-logs)
- [What the server learns](#what-the-server-learns)
- [Invariants](#invariants)
- [Scenarios for the implementation](#scenarios-for-the-implementation)
- [Required changes to other specs](#required-changes-to-other-specs)
- [Rejected alternatives](#rejected-alternatives)
- [Decisions](#decisions)

## Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all capitals.

Types, `enc`, `Seal`, `Pad`, and the decoder rules are those of the [vault format](vault-format.md#encoding). Operations, members, epochs, and approvals are those of the [sync protocol](sync-protocol.md#conventions).

| Term | Meaning |
| --- | --- |
| Agent | A program that reads items with its own key. It is not a device and not a member of a log. |
| Token | The text that holds an agent's secret seed and what the client must trust at first |
| Scope | The items of one vault that one agent may read |
| Bundle | One signed file with the current items of one scope, sealed for one agent |
| Scope key | The random key that seals one bundle |
| Client | The `seirei` command |
| App | The desktop app on an enrolled device |

## Summary

1. A person creates an agent in the app, chooses its scope, and enters the master password.
2. The app signs an `agent_set` operation into the vault's log. Every enrolled device now knows the agent, its public keys, and its scope.
3. The app shows the token once. The person gives it to the agent.
4. Whenever an item in the scope changes, a device makes a new bundle. It seals the items with a new scope key and wraps that key to the agent's public key.
5. The client gets the bundle from a local folder or from the sync server. It verifies the bundle, opens it, and records the use.
6. A person revokes the agent with the master password. An `agent_revoke` operation enters the log. No device that knows of it makes another bundle for this agent.

```mermaid
flowchart LR
    subgraph trusted["Enrolled device"]
        app["App"]
        vault[("Vault")]
    end
    subgraph where["Untrusted"]
        store[("Local agent store")]
        server["Sync server"]
    end
    subgraph agentside["Where the agent runs"]
        cli["seirei"]
        child["Child process"]
    end
    vault --> app
    app -->|"bundle: only items in scope"| store
    app -->|"bundle: only items in scope"| server
    app -->|"agent_set, agent_revoke, audit_checkpoint"| server
    store --> cli
    server --> cli
    cli -->|"secret"| child
    cli -->|"signed use record"| store
    cli -->|"signed use record"| server
```

Three facts carry the design:

- **An agent never holds a vault key.** A vault key opens every item of the vault. An agent gets only keys that open its own bundles.
- **No key outlives a bundle.** Each bundle has a new scope key. After a revocation, nobody can forget to rotate a shared key, because none exists.
- **The log decides.** Agents live in the same signed, ordered log as devices. A revocation has one place in that order. Every device that sees the same log agrees on it.

## What this design does not protect

Read this section before you rely on the rest.

- **An agent can do anything with a secret in its scope.** It can print it, send it to a stranger, or store it. Cryptography cannot tell a good use from a bad one. The only strong limits are a small scope, secrets with few rights, and a revocation followed by new passwords.
- **Prompt injection is outside the reach of this design.** An agent that reads hostile text can be made to leak every secret in its scope, with a valid token and a valid audit trail. [Prompt-injected agents](#prompt-injected-agents) lists what helps, and none of it is a boundary.
- **A revocation does not take anything back.** It protects only versions that are written later.
- **The use log is a statement by the agent's own client.** A thief who reads a bundle with other software leaves no record. The [exposure list](#exposure-list) does not depend on the agent.
- **An agent that runs as the same operating system user as the app is not contained.** It cannot open a locked vault, but it can read the Secret Key file, log keys, or attack the unlocked app, like any [malware with the user's privileges](../threat-model.md#malware-with-the-users-privileges). An agent that a person does not trust needs its own user account, container, or computer.

### Prompt-injected agents

These measures lower the chance or the damage. Each one is policy or interface. A hostile program with the token ignores all of them.

| Measure | What it does | Why it is not a boundary |
| --- | --- | --- |
| Small scopes, chosen item by item | Limits what one injection can leak | It does nothing for the items inside. |
| [Run only](#agent-details), so that `seirei` gives secrets to a child process and not to the agent's own output | Keeps secrets out of the model's context and transcripts by accident | The agent chooses the child process. `seirei run -- sh -c '...'` can send the secret anywhere. |
| [Masked output](cli.md#masking) | Hides a value that a child prints | A child can encode the value. |
| Expiry and the exposure list | Shortens the exposure, and says what to change afterward | The leak has already happened. |
| Advice in the app: use credentials with few rights, and restrict the agent's network access | Limits what a leaked secret can do, and where it can go | Seirei Pass does not control the service or the network. |

Version 1 does not ask a person to approve each use in the app. That should come next, because it is the only measure on this page that can stop an injected agent before a leak.

The app MUST say this when a person creates an agent, in plain words, for example: "This agent can leak anything that you select here. Seirei Pass cannot prevent that."

## Agent identity

### Keys

Each agent has one 32-byte secret, `agent_seed`, from `random(32)`. Two key pairs come from it:

```text
prk                   = HKDF-Extract(salt = 32 zero bytes, ikm = agent_seed)
signing_seed          = HKDF-Expand(prk, "seirei-pass/v1/agent-signing-key" || 0x00, 32)
agreement_private_key = HKDF-Expand(prk, "seirei-pass/v1/agent-agreement-key" || 0x00, 32)
agent_id              = SHA-256(enc("seirei-pass/sync/v1/agent-id", signing_public_key: bytes[32]))
```

The signing key is Ed25519, and it follows the [verification rule](sync-protocol.md#ed25519-verification-rule) of the sync protocol. The agreement key is X25519.

- In version 1, the app MUST generate the seed. It MUST NOT accept a public key that an agent made. That can come later as a second way.
- The label of `agent_id` differs from the one of `device_id`. The same key therefore never names a device and an agent.
- An agent signs only sessions and use records. Each has its own label, so no agent signature passes as an operation.
- An agent MUST NOT share its seed with another agent. Two jobs that should be revoked separately need two agents.

### Token

The app makes the token, shows it once, and forgets it.

| Field | Type | Rule |
| --- | --- | --- |
| `token_version` | `u16` | 1 |
| `agent_seed` | `bytes[32]` | |
| `source` | `u8` | 1 is local, 2 is server |
| For source 1: `publisher_key` | `bytes[32]` | The signing public key of the device that makes the bundles |
| For source 1: `vault_ids` | `list<id>` | Sorted, 1 to 8 |
| For source 2: `server_origin` | `str` | As the person configured it, at most 256 bytes |
| For source 2: `vaults` | `list<VaultPin>` | Sorted by `vault_id`, 1 to 8 |

A `VaultPin` is a trusted point in one log. It is always the first `agent_set` of this agent in that log. Its fields are `vault_id: id`, `seq: u64`, `operation_hash: bytes[32]`, `epoch: u32`, and `members: list<bytes[32]>`, the sorted signing public keys of all members at that point. A pin has at most 64 members.

```text
check = SHA-256("seirei-pass/v1/agent-token-check" || 0x00 || body)[0..4]
text  = "srpa1_" || base64url(body || check)
```

A token for one vault has 128 characters with the local source. With the server source, an origin of 30 characters, and three devices, it has 322.

- The token MUST NOT hold or depend on the master password, the Secret Key, an account key, a vault key, or a device key.
- The token carries no name, scope, or expiry. Those can change, so the client reads them from the log or the bundle.
- The fixed prefix and the check let a secret scanner recognize a leaked token without a server. GitHub [describes the same two reasons](https://blog.github.com/engineering/platform-security/behind-githubs-new-authentication-token-formats/) for its tokens. The first implementation MUST add a rule for `srpa1_` to the secret scan in `scripts/check`.
- A token is a bearer secret. Whoever has it is the agent.

The app MUST NOT store the seed or the token, and MUST wipe both when the person closes the screen. If the person lost the token, they create another agent.

A token belongs in the operating system's credential store, or in the secret store of the person's job system. `seirei` MUST NOT write it to a file. The [client's rules](cli.md#token) say where it looks for a token.

## Scope

A scope belongs to one agent and one vault. It has one of two kinds:

| Kind | Meaning | When a new item appears in the vault |
| --- | --- | --- |
| 1, items | A list of `item_id` | The agent cannot read it. |
| 2, whole vault | Every item of the vault | The agent can read it without another approval. The app MUST warn about this when the person selects this kind. |

- A scope only permits reading. In version 1, an agent MUST NOT write to the vault, and the server MUST refuse an append in an agent's session.
- The smallest unit is an item. An agent that may read an item can read all of its fields.
- An agent can have scopes in up to 8 vaults. Each vault's log holds its own scope.
- The app MUST NOT offer a scope that depends on tags, titles, or a search. An ordinary edit could then widen a scope without the master password.
- An item that moves to another vault gets a new `item_id`, so it leaves every item scope.

**Cryptography enforces the scope.** An agent outside this design could hold the vault key, and its client could hide the other items. That is a policy, and one changed program defeats it. Here, the items outside the scope are never sealed to a key that the agent has. An agent with every file, every log, and the server's help can still open only its own bundles.

## Bundles

A bundle is a complete copy of what one agent may read in one vault. A new bundle replaces the old one.

### Bundle bytes

| Offset | Field | Type |
| --- | --- | --- |
| 0 | Header, object type 11 | `bytes[8]` |
| 8 | `vault_id` | `id` |
| 24 | `agent_id` | `bytes[32]` |
| 56 | `publisher_device_id` | `bytes[32]` |
| 88 | `log_seq` | `u64` |
| 96 | `log_hash` | `bytes[32]` |
| 128 | `counter` | `u64` |
| 136 | `issued_at` | `time` |
| 144 | `expires_at` | `u64` |
| 152 | `encapsulated_key` | `bytes[32]` |
| 184 | `wrapped_scope_key` | `bytes[48]` |
| 232 | `sealed_length` | `u32` |
| 236 | `sealed_content` | `bytes[sealed_length]` |
| End | `signature` | `bytes[64]` |

```text
scope_key = random(32)
info      = enc("seirei-pass/v1/agent-scope-key", bundle[0..152])
(encapsulated_key, wrapped_scope_key) =
    SealBase(agent agreement public key, info, aad = "", scope_key)
sealed_content = Seal(scope_key, purpose = 12, aad = bundle[0..236], Pad(BundleContent, sizes))
signature = Ed25519-Sign(device signing key, enc("seirei-pass/v1/agent-bundle", all bytes before it))
```

HPKE uses the same suite as a [key package](vault-format.md#key-package). `sizes` holds the powers of two from 1,024 to 1,048,576. HPKE base mode does not prove who made a bundle, so the client MUST check the signature first.

- `log_seq` and `log_hash` are the verified head from which the publisher made the bundle.
- `counter` is the `sequence` of the publisher's [manifest](vault-format.md#type-6-manifest). It orders the bundles of one device.
- `expires_at` is a copy of the value in the newest `agent_set`.
- Each bundle MUST have a new scope key and a new ephemeral key pair, even if its content did not change. The publisher MUST wipe the scope key after use. No file keeps it.

### Bundle content

| Field | Type | Rule |
| --- | --- | --- |
| `agent_name` | `str` | |
| `vault_name` | `str` | |
| `output_policy` | `u8` | See [agent details](#agent-details) |
| `max_offline_hours` | `u16` | See [agent details](#agent-details) |
| `audit_epoch` | `u32` | The vault epoch of `audit_public_key` |
| `audit_public_key` | `bytes[32]` | See [use records](#use-records) |
| `items` | `list<BundleItem>` | Sorted by `item_id` |

A `BundleItem` has `item_id: id`, `change_id: id`, `item_type: u16`, `in_conflict: u8`, `title: str`, `tags: list<str>`, and `fields: list<Field>`.

- The content MUST hold only items of the scope that exist and that have a displayed version. It holds that version only, without its history, its parents, or its timestamp.
- `in_conflict` is 1 if the item has more than one current version, and 0 otherwise. The client then warns that the value can be wrong.
- The content MUST NOT hold vault settings, device names, or anything about an item outside the scope, including how many there are.
- If the content does not fit in the largest size, the app MUST NOT publish and MUST NOT leave items out silently. It keeps the last bundle, warns the person, and asks for a smaller scope.

### Who publishes, and when

A device publishes only while its own verified log says that it is a member. It publishes only for agents that this log contains and has not revoked, with the scope of the newest `agent_set`.

- A device MUST make a new bundle when an item in the scope changes, when the agent changes, after a device revocation, and after a key rotation.
- A **server bundle** MUST hold only versions from the verified log. A device with unsent changes sends them first. This rule keeps an edit away from a revoked agent even if its author does not know of the revocation yet. [A forked log](#a-forked-log) is the exception.
- A **local bundle** also holds the device's own unsent changes, so that a local agent works with no server. The cost is [one accepted limit](#what-a-leaked-token-can-still-read).
- A device whose status is Frozen or Incomplete MUST NOT publish by itself, because the server may be hiding a revocation from it. The app MUST show which agents are out of date. For local bundles only, it MAY publish after the person confirms the list of agents.
- A device MUST NOT publish for an agent whose `expires_at` has passed.
- The device MUST run a publication and a sync exchange for the same vault one after the other, never at the same time.

## How an agent gets its bundle

The `source` in the token selects one way. A client MUST NOT switch to the other one.

| | Local source | Server source |
| --- | --- | --- |
| Where the bundle is | The agent store, a folder on the same computer | The sync server |
| Works without a network | Always | Yes, from the client's cached bundle, for up to `max_offline_hours` |
| Whose signature the client accepts | Only the device in the token | Any member of the log |
| Sees unsent changes of the device | Yes | No |
| A revocation takes effect | When that device learns of it and deletes the bundle | When the server learns of it, or when each device learns of it if the server is hostile |
| Needs the app to run | To make new bundles, not to read | To make new bundles, not to read |

The client never opens the account directory. That directory has an [exclusive lock](vault-format.md#layout), and its manifest needs the account key.

### Local source

```text
agents/<agent_id>/
    <vault_id>.bundle
    spool/<vault_id>/<chain_id>-<seq>.record
```

`agents/` lies next to `accounts/`. The IDs are lowercase hexadecimal, and `<seq>` is decimal. Directories have mode `0700`, and files have mode `0600`.

- The app MUST replace a bundle with a flushed temporary file and a rename, so that the client reads the old or the new bundle and never a part of one.
- The app MUST NOT follow a symbolic link in the agent store.
- An agent that runs as another operating system user cannot read this folder. It needs the server source, or a container.
- The app MUST offer the local source for an agent that runs as the same operating system user as the app. When the person selects this source, the app MUST warn that this [does not contain a hostile agent](#what-this-design-does-not-protect).
- A container can mount the folder of one agent. It then sees nothing of the account or of other agents.
- The person MUST create an agent with the local source on the computer that the agent uses.
- Only that device publishes local bundles for this agent, and the [agent details](#agent-details) name it. If a person revokes that device, the app MUST say which agents stop getting data.

### Server source

The client opens a session with the agent's signing key, as [a device does](sync-protocol.md#authentication), but with the label `agent-session`. For each vault it then does the following:

1. It fetches the **header chain** after the last operation that it verified, or after the pin in the token. The chain holds every header and signature. It holds the payloads of all kinds except `data` and `audit_checkpoint`, which the server MUST leave out.
2. It verifies the chain by the rules of [log validity](sync-protocol.md#log-validity), and starts with the head, the epoch, and the members of the pin. The pin also says that this agent is in the log at that point, with the keys from the seed. The client skips three checks that it has no data for: the hash of a payload that it does not get, whether a new device or agent ID appeared before the pin, and whether an `agent_revoke` names another agent that exists.
3. It checks that the chain has not revoked this agent. If it has, the client deletes its cached bundle, sends its [waiting records](#offline-records), and stops.
4. It fetches the bundle, and runs the checks below.
5. It stores the bundle, still sealed, with the new verified head, in one atomic write.

### Checks on a bundle

The client MUST run these checks in this order, and MUST use nothing from a bundle that fails one:

1. The bytes decode, and `vault_id` and `agent_id` are the expected ones.
2. The signature is valid for the publisher's key. With the local source, that is `publisher_key`. With the server source, the publisher is a member **at the client's verified head**, not only at `log_seq`. A revoked device could otherwise sign an old position.
3. With the server source, `log_seq` is not above the verified head, `log_hash` is the hash in the verified chain, and `log_seq` is not below the newest `agent_set` of this agent. That is the pin until the chain has a newer one.
4. The bundle is not older than the newest one that the client ever accepted, also if the client has dropped that one since. For the server source, it compares `log_seq`. For the local source, it compares `counter`.
5. `expires_at` is 0 or in the future.
6. The scope key and the content open, and the content decodes.

If the verified chain revokes the publisher of the stored bundle, the client MUST stop using that bundle, even if the server offers no new one.

A client with no stored state, such as a job in a new container, has only the pin. It can detect a changed bundle and a publisher that is not a member. It cannot detect that a hostile server shows an older bundle or an older chain, back to the pin. The person can shorten that window by replacing the agent with a new one, because its pin is newer.

## Create, change, and revoke an agent

Only the app on an enrolled device can create, change, or revoke an agent. `seirei` MUST NOT do any of these. Each change needs an [approval](sync-protocol.md#approval), which is the master password for exactly this change. Every other member shows a [notice](sync-protocol.md#notices), as for a device change. The rules for retries, cancelled changes, and several vaults are the same too.

One rule is stricter. After `head_mismatch`, an `agent_set` is the same change only if the log has no newer `agent_set` or `agent_revoke` for this agent than the one that the person saw. Otherwise the app MUST show the new state and ask again. An old change could otherwise bring back an item that another device just removed from the scope.

A vault without sync has no log. When a person creates the first agent in such a vault, the app follows [Starting to sync](vault-format.md#starting-to-sync), but without a server. The log then exists only on this device, and it starts with a `genesis`. From then on, the vault keeps its old vault keys and changes its epoch through the log, like a vault that syncs. The app does not append `data` operations until the person turns on sync. The same log then goes to the server, so agents and checkpoints stay valid.

### New operations

| Kind | Payload | `epoch` |
| --- | --- | --- |
| `agent_set` | `signing_public_key: bytes[32]`, `agreement_public_key: bytes[32]`, `expires_at: u64`, `sealed_details: bytes` | Unchanged |
| `agent_revoke` | `list<bytes[32]>`, 1 to 64 sorted agent IDs | Unchanged |
| `audit_checkpoint` | `list<Checkpoint>`, see [checkpoints](#checkpoints) | Unchanged |

These rules join log validity:

- The keys in an `agent_set` pass the [key check](sync-protocol.md#key-check), and the agreement key is not all zero.
- If the log already contains the agent, both keys are the same as before.
- An `agent_set` MUST NOT name an agent that the log has revoked. A revoked agent never returns.
- An `agent_revoke` names only agents that the log contains and has not revoked.
- An agent is not a member. An operation whose `device_id` is an agent ID is invalid.
- A vault has at most 64 agents that are not revoked.

### Agent details

`sealed_details` hides the rest from the server:

```text
aad = enc("seirei-pass/v1/agent-details", vault_id: id, epoch: u32,
          author_device_id: bytes[32], agent_id: bytes[32])
sealed_details = Seal(vault key of epoch, purpose = 13, aad, Pad(AgentDetails, sizes))
```

`sizes` holds 1,024, 4,096, 16,384, and 65,536.

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | `str` | 1 to 256 bytes, chosen by the person |
| `source` | `u8` | As in the token |
| `publisher_device_id` | `bytes[32]` | The device that makes local bundles, or 32 zero bytes for the server source |
| `scope_kind` | `u8` | 1 is items, 2 is whole vault |
| `item_ids` | `list<id>` | Sorted, 1 to 1,024 for kind 1, empty for kind 2 |
| `output_policy` | `u8` | 1 is run only, 2 is any output. The default is 1. The client enforces it. |
| `max_offline_hours` | `u16` | How long the client uses a cached server bundle, counted from the last time that it verified the chain. The default is 72. The client enforces it. |
| `max_uses_per_hour` | `u32` | 0 is no limit, and the default. The client enforces it. |

The app MUST use these defaults for a new agent. Another value needs an explicit choice by the person, for this agent.

If the epoch changes before an `agent_set` commits, the device MUST seal the details again under the new vault key before it signs again. If a device cannot open the details, it MUST NOT publish for this agent, and it MUST tell the person which device wrote them.

### Create an agent

1. The person chooses a name, the vaults, the scope in each vault, and the source. The app fills in the defaults for the [expiry](#expiry) and the [policies](#agent-details), which the person can change. The app shows how many items the agent will read, and lists them.
2. The app shows the warning about [what it cannot prevent](#prompt-injected-agents), and the warnings for a [whole vault](#scope) and for the [local source](#local-source) if they apply. It asks for the approval.
3. The app generates the seed. It signs one `agent_set` for each vault, and stores a mark that nobody has seen the token yet.
4. After the commit in every vault, the app publishes the first bundles. Each pin is the agent's own `agent_set` in that vault.
5. The app shows the token, and removes the mark when the person confirms that they saved it. If the app stops before that, the token is gone, and the app MUST offer to revoke the agent.

### Change an agent

The person can change the scope, the expiry, or a policy with a new `agent_set`. The token stays valid. The set of vaults is fixed, because the token pins each one. Another vault needs a new agent.

A narrower scope works like a small revocation. The next bundle leaves the item out, and later versions of it are never sealed to this agent.

### Revoke an agent

1. The person selects the agent and gives an approval.
2. The app appends one `agent_revoke` in each vault of the agent.
3. The app deletes the agent's local bundles. An honest server deletes its bundle and refuses the agent as soon as the operation commits.
4. The app imports the use records that still wait, up to the [daily limit](#rate-limits), and shows how many are left in the spool. If its own checkpoints do not cover all records that it has, it appends an `audit_checkpoint`.
5. The app shows the [exposure list](#exposure-list), and says that a revocation alone is not enough if the token leaked.

**Without a connection.** The operation cannot commit while the device is offline or Frozen. The app MUST then store a pending mark in the account, stop publishing for the agent, and delete its local bundles on this device, before it reports success. The mark survives a lock and a restart, although the approval does not. It ends when the operation commits or when the person cancels the revocation. After a restart, the app asks for the approval again. Until the commit, the server and other devices do not know of the revocation. The same applies to the agents in a pending device revocation.

**What rotates.** A scope key seals one bundle and is never used again. The rotation is therefore part of every publication, and a revocation only ends the wrapping to one agent. The vault key does not change, because the agent never had it. Bundles of other agents do not change either, because they share no key with this one.

**What a revocation without this property would do.** If a device only marked the agent as revoked and kept sealing to it, the agent would read every later version. The [model](../../verification/tla/agent-access.md) has this variant as a run that must fail.

### Revoke a device

A stolen device can add an agent with its signing key, or widen the scope of one that exists. That agent would outlive the device. When a person revokes a device, the app MUST therefore do the following:

- It MUST list every agent whose `agent_set` operations include one by the revoked device, also if another device added the agent first. It MUST select all of them for revocation by default. The approval names the ones that remain.
- After `head_mismatch`, it MUST compute this list again from the current log. If the list or the scope of an agent in it changed, the app MUST show the new list and ask for a new approval, also if the members are the same. The thief could otherwise add an agent while the revocation is on its way.
- It MUST append the `agent_revoke` before the `epoch_change`, in the same batch. A device that knows of the second operation then always knows of the first.
- After the `epoch_change`, the remaining devices MUST make new bundles for every remaining agent. Clients no longer accept bundles by the revoked device, and the audit key changes with the epoch.

A revoked device holds no key of another agent, so no other agent needs a new token.

### After a restore or a new log

A [restored vault](sync-protocol.md#recovery) and a [new log](sync-protocol.md#starting-a-new-log) have a new `vault_id`. They contain no agents. No device in the new log makes another bundle for a token of the old vault, and the person creates new agents. A device that is still on the old log does not know about the new one, so it can go on publishing for the old agents. [Agents and the new log](sync-protocol.md#agents-and-the-new-log) has the rules for the app. A backup file holds no agent, no token, and no audit log.

## What a leaked token can still read

Assume that a thief has the token. HPKE [has no forward secrecy](https://www.rfc-editor.org/rfc/rfc9180.html#section-9.7.4) for the recipient, so the token opens every bundle that was ever made for this agent.

| Data | Before the revocation | After the revocation |
| --- | --- | --- |
| Anything that the thief or the agent already fetched | Readable | **Readable forever** |
| An older bundle, if a copy exists, for example on a hostile server, in a disk backup, or in a client's cache | Readable | **Readable forever** |
| The newest bundle on an honest server | Readable | Not served. The server deletes it. |
| A version that enters the log after the `agent_revoke` | Not applicable | **Never readable** through the server source |
| An edit on a device that a hostile server keeps on [another branch](#a-forked-log) of the log | Not applicable | Readable, until that device learns of the revocation |
| A change on a device that has not learned of the revocation yet, for an agent with the local source | Readable | Readable to someone who can also read that device's agent store, until the device learns of the revocation |
| Items outside the scope, older versions that were in no bundle, other agents' bundles, vault keys, the master password, and the Secret Key | Never readable | Never readable |

- A bundle holds only current versions. A password that was replaced before the agent was created is in none of them.
- A thief cannot write to the vault, add an agent, or enroll a device. A thief can sign false use records in the agent's name.
- A secret whose value did not change since the revocation is still exposed. The person MUST change it at the service that uses it. The app MUST say so.

### A forked log

A hostile server can hide the revocation from one device, accept an edit from that device, and show the result to nobody else. The device then has a verified log without the revocation. It is Current, so it publishes the edit, and the revoked agent can read it. The [model](../../verification/tla/agent-access.md) finds this in 6 states.

This is the limit that the sync protocol states for [every hidden change](sync-protocol.md#when-a-device-never-sees-a-notice) and for a revoked device. No rule for agents can remove it. The branches never join, so the fork shows as soon as the two devices compare heads. Until then:

- The app MUST list the members that have not confirmed an `agent_revoke`, as it does for a device change. It MUST say that the agent may still read what such a device publishes.
- The person SHOULD open the app on every other device after a token leaked, and use the [direct comparison](sync-protocol.md#what-clients-cannot-detect).

An honest server cannot cause this, because it accepts one append for each head.

## Expiry and rate limits

### Expiry

`expires_at` is a time in milliseconds since the Unix epoch, or 0 for no expiry. It works at three places:

| Place | Effect | Holds against |
| --- | --- | --- |
| Devices | They make no more bundles for the agent. | A thief with the token, for later versions |
| Honest server | It refuses sessions and bundles. | A thief with the token who has no copy yet |
| Client | It refuses to use the bundle, and deletes it. | Nobody. A thief uses other software. |

An expiry is not a revocation in the log. The person can extend it with a new `agent_set` and an approval. The app SHOULD offer to revoke agents that expired.

Expiry depends on a clock, and clocks can be wrong. A device whose clock is slow publishes for too long, and one whose clock is fast stops too early. Both end when the clock is right. A person who needs certainty revokes the agent.

These rules apply when the person creates an agent or changes its expiry:

- The app MUST set the expiry to 90 days from now by default.
- The app MUST NOT accept an expiry more than 365 days from now. The only exception is "no expiry", which the person MUST select explicitly.
- If the app rounds `expires_at` up to a full day, it applies the limit before it rounds.

Only the app enforces the limit of 365 days. The log does not prove when an `agent_set` was signed, so other devices and the server cannot check it.

### Rate limits

A bundle holds the whole scope. One successful fetch therefore gives a thief everything that the agent can read at that time, and **no rate limit changes that**. The limits have other purposes:

| Limit | Value | Who enforces it | Purpose |
| --- | --- | --- | --- |
| Requests to the server | 600 per hour for each agent | Honest server | Protects the server |
| Use records | 1,000 per day for each agent | Honest server, and the app for the local store | Keeps a broken or hostile agent from filling the log |
| Uses | `max_uses_per_hour`, off by default | Client | Shows a runaway agent early. Policy only. |

The server MUST enforce the first two limits, and returns `429` with `Retry-After`. For the local source, the app MUST enforce the second one, and leaves the records over the limit in the spool until a later day.

The values are a start, and no measurement supports them yet. We revisit them after real use.

## Audit logs

Two logs answer two different questions. The app MUST keep them apart and MUST NOT present the second one as complete.

| | What could the agent read? | What did the agent use? |
| --- | --- | --- |
| Name | Exposure list | Use log |
| Source | The operation log, signed by devices | Records signed by the agent's client |
| Complete | Yes, for versions in the log that this device has verified | No. Only the honest client writes it. |
| Use it to | Decide which passwords to change after a leak | Understand what an agent did, and find surprises |

### Exposure list

The log already holds every `agent_set` and `agent_revoke`, with the device that signed it, in one order that [cannot be changed unnoticed](sync-protocol.md#rollback-and-fork-detection). From it, any device can compute which items an agent was allowed to read, and which versions entered the log while it was. No new structure is needed.

The app MUST offer this list for each agent, also after its revocation. Two kinds of exposure are not in the log: an unsent change in a local bundle, and every change in a vault without a server. The device that publishes a local bundle MUST therefore store the `item_id` and `change_id` of each version in it that the log does not hold, before it writes the bundle. They go into [objects of their own](#vault-format), and deleting old use records never touches them. **Only that device can show them.** On any other device, the app MUST say that the list for an agent with the local source can be incomplete, and which device has the rest.

### Use records

The client writes one record for each command and vault that releases a secret, or that the client refuses after it read the references.

| Offset | Field | Type |
| --- | --- | --- |
| 0 | Header, object type 12 | `bytes[8]` |
| 8 | `vault_id` | `id` |
| 24 | `agent_id` | `bytes[32]` |
| 56 | `chain_id` | `id` |
| 72 | `seq` | `u64`, not 0 |
| 80 | `prev_hash` | `bytes[32]` |
| 112 | `audit_epoch` | `u32` |
| 116 | `encapsulated_key` | `bytes[32]` |
| 148 | `sealed_length` | `u32` |
| 152 | `ciphertext` | `bytes[sealed_length]` |
| End | `signature` | `bytes[64]` |

```text
record_hash = SHA-256(enc("seirei-pass/v1/use-record-hash", all bytes: bytes))
(encapsulated_key, ciphertext) =
    SealBase(audit_public_key, enc("seirei-pass/v1/use-record-key", record[0..116]),
             aad = "", Pad(UseContent, sizes))
signature = Ed25519-Sign(agent signing key, enc("seirei-pass/v1/use-record", all bytes before it))
```

`sizes` holds the powers of two from 512 to 16,384. The smallest record is 744 bytes long. If the uses of one command do not fit, the client writes several records, and all of them MUST be durable before it releases the first secret. A label that is longer than 256 bytes is cut at a character boundary.

The audit key pair belongs to the vault and its epoch. Every member can derive it, and a device that was revoked cannot derive the next one:

```text
audit_private_key = HKDF-Expand(HKDF-Extract(salt = vault_id, ikm = vault key of the epoch),
                                "seirei-pass/v1/audit-key" || 0x00 || epoch: u32, 32)
```

`UseContent` has these fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `recorded_at` | `time` | The client's clock, for display only |
| `action` | `u8` | 1 is read, 2 is run, 3 is inject |
| `result` | `u8` | 1 is released, 2 is refused |
| `program` | `str` | For `run`, the file name of the program without its path and arguments. Otherwise empty. |
| `uses` | `list<Use>` | `item_id: id`, `change_id: id`, and `labels: list<str>` |

A record MUST NOT contain a secret value, a hash or length of one, a command argument, a template, an environment variable, or free text from the agent. A refused reference that matches nothing is recorded with an empty list, because its text can hold anything.

### Write a record

- The client MUST store the record durably **before** it releases the secret. A crash can then leave a record without a use, and never a use without a record.
- "Durably" means flushed to the spool, or accepted by the server with `201`. If neither works, the client MUST NOT release the secret.
- Each installation of the client has its own `chain_id`, from `random(16)`, for each vault. `seq` starts at 1 and grows by 1. `prev_hash` is the `record_hash` of the record before it, or 32 zero bytes. Two installations never write to one chain, so they have nothing to reconcile.
- The client MUST find the last `seq` and `record_hash` in the same file that it flushes with the new record. A crash then never leaves a number without its record.
- The client MUST hold a lock on the chain while it writes. A client that cannot keep state starts a new chain for each command.

### Offline records

An offline client writes its records to its spool, still sealed and signed. It sends them in the order of `seq` when it is online again, before it fetches a new bundle. Sending a record again is harmless, because the receiver knows its hash.

- The **local source** has its spool in the agent store. The app imports records when it is unlocked.
- The **server source** has its spool in the client's state directory.

A revocation can arrive while records still wait. The server MUST therefore accept records from a revoked or expired agent for 30 days, within the rate limit, and nothing else from it. The app MUST mark every record that arrived after the revocation, because a thief can send such records too.

The arrival order says nothing about the time of use. The app MUST show `recorded_at` as a claim by the agent.

### Checkpoints

The receiver puts the records of one agent and vault in one list, in the order of arrival. For the server source, the server is the receiver. For the local source, the app is.

```text
list_hash(0) = 32 zero bytes
list_hash(n) = SHA-256(enc("seirei-pass/v1/use-list", vault_id: id, agent_id: bytes[32],
                           n: u64, list_hash(n - 1): bytes[32], record_hash(n): bytes[32]))
```

A device that has read the list up to position `n` signs this fact into the operation log. A `Checkpoint` has `agent_id: bytes[32]`, `position: u64`, and `list_hash: bytes[32]`. An `audit_checkpoint` holds 1 to 64 of them, sorted by `agent_id`.

- A device MUST verify each record before it counts it: the signature, the agent, the vault, and that the hash is new in the list. It MUST check that `prev_hash` is the hash of the record with the `seq` before it, and MUST show a gap if it is not. It MUST show two different records with the same `chain_id` and `seq` as a **copied client**. That is a thief, or a computer whose files were cloned. A record that fails keeps its place in the list, because its hash is part of `list_hash`, but the app MUST NOT show it as a use. The app shows a valid record that it cannot open as unreadable.
- A device MUST check a new list against its own earlier list. If the new list does not extend it, the device MUST keep its own list, and MUST show that records were changed or removed.
- A device MUST also compare its list with every checkpoint in its verified log. If one does not agree, the device MUST show which device signed it, and MUST NOT call the use log complete. A checkpoint alone never makes the device refuse new records, because a stolen device can sign a false one. After the revocation of its author, the person can set such a checkpoint aside. The app keeps showing that this happened.
- None of this freezes sync.
- A device SHOULD append a checkpoint once a day if it has records that its own checkpoints do not cover.
- A checkpoint needs no approval and causes no notice.
- `position` MUST be higher than in the last checkpoint **by the same author** for the same agent. This rule is part of log validity. One author's checkpoint never blocks another author.
- After `head_mismatch`, a device builds its checkpoint again or drops it.

The log can be [forked only visibly](sync-protocol.md#rollback-and-fork-detection), so nobody can take back a checkpoint. On a device that verified it, a record under an honest checkpoint cannot disappear without a warning. This holds against the server, a thief with the token, and a stolen device. It does not say who is wrong when two checkpoints disagree.

Only the publishing device has the use list of an agent with the **local source**. Other devices see its checkpoints, but have no list to compare. The app MUST say so there.

### Delete old records

A device keeps each use record for one year, which is 365 days. The server keeps it for 90 days. Each of them counts from the time when it got the record, by its own clock. It never counts from `recorded_at`, which is a claim by the agent.

- A device or server MUST NOT delete a record before this time.
- It MUST NOT delete a record that no checkpoint covers. A checkpoint covers the records up to its `position`, and it counts here only if its `list_hash` agrees with the list of this device or server.
- When both conditions hold, it SHOULD delete the record.
- It MUST keep the position, `record_hash`, `prev_hash`, `chain_id`, and `seq` of each deleted record. The list then never gets shorter, and the checks for `list_hash`, gaps, copied clients, and records that arrive twice still work.
- For a deleted record, the server sends these five values instead of the record. A device that already has the record MUST keep its own copy for the full year.
- A device that never had the record cannot verify these values or show the use. The app MUST show how many records it is missing for this reason, and MUST NOT call the use log complete. If no agreeing checkpoint covers such a record, the app MUST show that the server removed it too early. The device MUST NOT sign a checkpoint over that record, because its own checkpoint would hide this evidence.

This has four costs. A device whose clock is far ahead deletes records too early, and they do not come back when the clock is right. A device that does not sync for more than 90 days can miss uses. A device that never had a record cannot tell whether a hostile server deleted it early. The server still knows how many records an agent sent, also after it deleted them.

These rules never shorten the [exposure list](#exposure-list).

### What the use log shows and hides

| Event | Result |
| --- | --- |
| The server removes or changes a record below a checkpoint | Every device that verified the checkpoint and reads the list shows it. If the server says that it [deleted an old record](#delete-old-records), a device without a copy shows a missing record. |
| The server removes a record above the last checkpoint, and later records of the same chain arrive | The app shows a gap in the chain. |
| The server hides the newest records of a chain | **Nobody notices.** This looks the same as an agent that did nothing. |
| Someone deletes the spool before the records are sent | As above |
| A thief uses the token with the honest client | A new `chain_id` appears. The app MUST show new chains, because an unexpected one is a sign of a copied token. |
| A thief uses other software | **No record.** |
| A thief signs false records in a new chain | They appear as uses by the agent. The app cannot tell them apart. |
| A thief signs a false record to fill a gap that the server made | The next honest record names another `prev_hash`, so the gap stays visible. |
| A stolen device signs a false checkpoint | The app shows a conflict and its author. New records still arrive. |

Records are not needed to open the vault. A lost use log never blocks a person.

A device that joins later can derive the audit keys of all epochs, so it can read the records that the server has not deleted yet.

## What the server learns

The server stays zero-knowledge. It never gets an item, a title, a scope, an agent's name, a token, or a key that opens a bundle. This table extends the [metadata table](sync-protocol.md#metadata) of the sync protocol.

| Visible data | Why | How it is reduced |
| --- | --- | --- |
| Number of agents, their IDs, public keys, and expiry | Access control | No name. The app MAY round `expires_at` up to a full day. |
| Which vaults share an agent | An agent uses one key | None. The person can create one agent for each vault. |
| Which device added, changed, or revoked an agent, and when | Order of operations | None |
| That an agent's bundle changed, and when | Storage | It shows that an item in this scope probably changed. The upload has the same random delay as a change set. |
| Size of a bundle | Storage | Padded to a power of two, from 1 KiB to 1 MiB |
| Size class of the agent details | Storage | Four sizes. A large class shows that the scope lists many items. |
| When, how often, and from which IP address an agent fetches or sends records | Transport | None |
| Number of installations, from `chain_id` | Order of records | None |

An agent with the server source also learns something about the vault: how many operations its log has, who signed each one, their kinds and sizes, and the public keys of all devices and agents. It learns no content.

## Invariants

The [TLA+ model](../../verification/tla/agent-access.md) checks these rules. Each one has at least one run that removes a rule and must fail.

| ID | Invariant |
| --- | --- |
| AG-INV-1 | **Scope.** Whoever holds an agent's key, with every file and message that ever existed, can read only items that an `agent_set` gave to this agent. |
| AG-INV-2 | **Revocation.** With the server source, no version that enters the log after an agent's revocation is ever readable for the agent, even if other devices do not know of the revocation. This does not cover an edit on [another branch](#a-forked-log). |
| AG-INV-3 | **Narrowing.** The same holds for an item that leaves the scope, until an `agent_set` adds it again, with the same exception. |
| AG-INV-4 | **Known scope.** Every bundle by an honest device, with either source, holds only items in the scope that this device knew when it made the bundle. |
| AG-INV-5 | **Stolen device.** After the revocation of a device, no agent that this device added or changed reads a later version, unless the person chose to keep the agent. The exception of AG-INV-2 applies. |
| AG-INV-6 | **Authentic bundles.** A client never uses a bundle by a device that its verified chain has revoked. |
| AG-INV-7 | **No rollback.** A client that keeps its state never accepts a bundle that is older than one that it accepted before. |
| AG-INV-8 | **Recorded use.** The honest client releases a secret only after a durable record. |
| AG-INV-9 | **Kept records.** A record under an honest checkpoint cannot disappear unnoticed from a device that verified the checkpoint and reads the list. |
| AG-INV-10 | **Visible gaps.** If an honest record of a chain arrived, the app shows whether an earlier one is missing, even if a thief signs a false one in its place. |
| AG-INV-11 | **Growing list.** The list of records that a device accepted only grows. A [deleted record](#delete-old-records) keeps its place. |
| AG-INV-12 | **Visible copies.** The app never shows a log as complete if it has two different records at one place of a chain. |

INV-15 and INV-16 of the sync protocol, about notices and approvals, also apply to `agent_set` and `agent_revoke`.

## Scenarios for the implementation

The first implementation MUST turn these into tests, next to the [conformance suite](sync-protocol.md#conformance-suite). Each test MUST be seen to fail against a broken build.

| ID | Scenario | Expected result |
| --- | --- | --- |
| AA-01 | A test holds an agent's token, the whole account directory, the server's database, and all bundles. It tries every key on every sealed box. | Only this agent's bundles open. |
| AA-02 | A person revokes an agent, and then edits an item in its scope. The server hides the revocation from a second device, which publishes. | No bundle holds the edit. |
| AA-03 | A person cancels the approval, or enters a wrong password, when they create, change, or revoke an agent | Nothing is signed or sent. |
| AA-04 | A stolen device widens the scope of an existing agent. The person revokes the device. | The app selects the agent for revocation. |
| AA-05 | A revoked device signs a bundle with an old `log_seq`, and the server delivers it | The client rejects it. |
| AA-06 | The server delivers an older valid bundle | A client with state rejects it. |
| AA-07 | A bundle has one changed byte, a wrong agent, a wrong vault, or a wrong signer | The client rejects it, and uses nothing from it. |
| AA-08 | The scope grows past the largest bundle | No new bundle, and a warning. The old bundle stays. |
| AA-09 | The client crashes at each step between the record and the release | A record exists for each secret that left the client. |
| AA-10 | The state directory is read-only, and the server does not answer | No secret is released. |
| AA-11 | The server removes, changes, or reorders a record below a checkpoint | Every device that verified the checkpoint and reads the list shows it. |
| AA-12 | An offline client uses secrets for a day, and then goes online | All records arrive once, in the order of `seq`. |
| AA-13 | Two clients use one token at the same time | Two chains, and no lost record |
| AA-14 | Planted secrets in item fields, command arguments, and environment variables | They appear in no record, log, error, or request. |
| AA-15 | An agent's session asks for `data` payloads, another agent's bundle, or an append | The server refuses. |
| AA-16 | The device is Frozen | It publishes no server bundle, and no local bundle before the person confirms. |
| AA-17 | One device removes an item from a scope. Another device has a signed but unsent change of the same agent. | The app asks the person again, and the item does not come back by itself. |
| AA-18 | A person revokes an agent while the device is offline, restarts the app, and edits an item in the scope | The local bundle disappears at once and does not come back. The app shows the revocation as pending until it commits. |
| AA-19 | A hostile server hides a revocation from one device and accepts its edit on another branch | The bundle holds the edit. The app on the revoking device lists the other one as unconfirmed. A direct comparison shows the fork. |
| AA-20 | A stolen device adds an agent between the approval of its own revocation and the commit | The app shows the new agent and asks again. |
| AA-21 | A stolen device signs a checkpoint with the highest position and a random hash | The app shows a conflict and its author. New records and honest checkpoints still arrive. |
| AA-22 | The server drops a record, and a thief signs another one with the same `chain_id` and `seq` | The app shows a gap, or a copied client if both arrive. |
| AA-23 | A new client with a new token starts with no state | It verifies the chain from the pin and reads the bundle. |
| AA-24 | A person creates an agent and changes no default. Another person enters an expiry of 366 days. | The first agent expires after 90 days, is run only, and works offline for 72 hours. The app refuses the second expiry. |
| AA-25 | Records are older than 90 days on the server and older than one year on a device. Some have no checkpoint, and some have only a false one. | Only the records under an agreeing checkpoint are deleted. The remaining values still agree with every checkpoint, and the app shows no false gap. A new device shows how many records it is missing. |

## Required changes to other specs

This page changes no other specification. The changes below are needed before anyone implements it. They join version 1 of both specifications, which is still a draft, so they need no new version number. The vault format [reserves](vault-format.md#reserved-numbers) the object types and the purposes below since [issue #57](https://github.com/seirei-app/seirei-pass/issues/57), and its manifest has the two lists of VA-6, with their limits. Everything else below is still missing.

### Vault format

The issue asks what the format must change to allow keys for single items or collections. The answer is one new key level **next to** the item keys, not above them. The keys of items on disk do not change:

```text
today:   vault key -> item key (one per version) -> item version
         vault key -> change set
new:     agent agreement key -> scope key (one per bundle) -> displayed versions in one scope
```

- **VA-1. Key hierarchy.** Add three rows to the [key table](vault-format.md#key-hierarchy): the scope key, 32 bytes, `random(32)`, one for each bundle, never stored. The agent seed, 32 bytes, `random(32)`, which exists only in the token. The audit private key, 32 bytes, derived from the vault key.
- **VA-2. Key rules.** Allow a vault key to seal agent details and to derive the audit key. State that a vault key never goes to an agent. State that the app may send a scope key outside the device only in wrapped form.
- **VA-3. Sealed box purposes.** Add purpose 12, scope key, bundle content, and purpose 13, vault key, agent details.
- **VA-4. Structures.** Add the [bundle](#bundle-bytes), its content, the [agent details](#agent-details), the [use record](#use-records) and its content, and the [token](#token). Add their labels: `agent-signing-key`, `agent-agreement-key`, `agent-token-check`, `agent-scope-key`, `agent-bundle`, `agent-details`, `use-record`, `use-record-hash`, `use-record-key`, `use-list`, and `audit-key`, each with the prefix `seirei-pass/v1/`.
- **VA-5. Object types.** Add type 11, bundle, type 12, use record, and type 13, use log segment. Types 11 and 12 can lie outside the account directory, and the app sends them to the server. Two sentences must change: that the app sends no file to a server, and that type 9 is the only one that belongs outside the account directory.
- **VA-6. Use log on the device.** Type 13 holds a run of consecutive records of one agent, up to 1 MiB, sealed with the account key under a new purpose 14. Sync records do not fit, because the limit of 100,000 records is shared with sync. A segment also needs the time when the device got each record, and a short form for a [deleted record](#delete-old-records).

  The [manifest](vault-format.md#type-6-manifest) has the list `use_log_segments`, sorted by `vault_id || agent_id || first_position`, and a second list, `exposed_versions`, sorted by `vault_id || agent_id || part`. An entry of the second list names an object of type 15, under purpose 16. It holds the [exposed versions](#exposure-list) that the log does not hold, as pairs of `item_id` and `change_id`. `part` counts from 1, so that a list can outgrow one object. Until the objects exist, the app [refuses an account](vault-format.md#fields-without-an-object-yet) in which one of the lists is not empty.

  This page said before that the second list is "in the same object", which could mean the manifest or the segment. It is in the manifest. Guilherme decided this on 2027-01-01, for [pull request #58](https://github.com/seirei-app/seirei-pass/pull/58), for these reasons:
  - **A segment can lose them.** An agent that never used a secret has no segment, but it can have many exposed versions. A segment without records has no first position of its own, so two of them would have the same key in the sorted list. The app also rewrites segments to delete old records, and it never deletes an exposed version.
  - **The manifest itself cannot hold them all.** One bundle can expose 1,024 versions, and each save writes the whole manifest. The manifest therefore holds only the hash of each part.
  - **There is one place for them.** An exposed version is never in a segment, so two places cannot disagree.
  - **They stay private.** The account key seals them, no object leaves the device, and the client of the agent never gets one.
- **VA-7. Local operation log.** A vault with an agent and no server has a log, a sync state, and sync records, and it keeps its old vault keys. The rules for a vault that does not sync must not apply to it. [Starting to sync](vault-format.md#starting-to-sync) must cover a start without a server. Turning sync off creates a new `vault_id`, so it ends every agent of the vault, and the app must say so. A vault whose log [replaced another one](sync-protocol.md#replace-a-log) keeps its `vault_id` and its agents.
- **VA-8. Agent store.** Add `agents/` to the [layout](vault-format.md#layout), with its modes. It is outside the lock and the commit protocol. The app rebuilds it from the account, and deletes a bundle whose agent is revoked or unknown at each unlock.
- **VA-9. Time.** The [encoding](vault-format.md#encoding) forbids any security decision that depends on a `time`. `expires_at`, `max_offline_hours`, and the [deletion of old records](#delete-old-records) depend on a clock on purpose, so the rule needs these three exceptions.
- **VA-10. Key changes.** A vault key rotation also needs new bundles, because the audit key changes. A change of the master password, the Secret Key, or the account key needs none. If malware ran on a device, the app MUST also offer to revoke every agent.
- **VA-11. Limits.** The format already has the limits of the two lists, 16,384 segments and 4,096 parts of exposed versions. If a list is full, the app MUST NOT drop an entry. It stops importing records, or it publishes no local bundle, and says so. Add 64 agents for each vault, 8 vaults for each agent, 1,024 items in an item scope, 1,048,576 bytes of padded bundle content, 16,384 bytes of padded use content, and 64 members in a token pin.
- **VA-12. Backup files.** State that a backup holds no agent and no use log.
- **VA-13. Test vectors.** Add the groups `agent-token`, `agent-keys`, `agent-bundle`, `agent-details`, `use-record`, `use-list`, and `audit-key` to the [plan](test-vectors/README.md#plan), with changed, truncated, and swapped cases.

### Sync protocol

- **SA-1. Operation kinds.** Add 5, `agent_set`, 6, `agent_revoke`, and 7, `audit_checkpoint`, with the [payloads](#new-operations) and validity rules on this page. An older verifier rejects an unknown kind and freezes, so every client and server needs the change before the first agent exists.
- **SA-2. Labels.** Add `agent-id` and `agent-session` to VF-2.
- **SA-3. Agent sessions.** A challenge can also name an `agent_id`. The session then belongs to an agent and permits only SA-4, reading its own bundle, and sending its own records. A revoked or expired agent can still use SA-4 up to its `agent_revoke`, and send records for 30 days. For everything else, the server MUST check at the current head, on every request, that the agent is in the log, is not revoked, and has not expired. The new error codes are `agent_revoked` and `agent_expired`, both with status 403.
- **SA-4. Header chain.** `GET /v1/vaults/{vault_id}/chain?after={seq}&limit={count}` returns headers and signatures. It returns payloads only for `genesis`, `device_add`, `epoch_change`, `agent_set`, and `agent_revoke`.
- **SA-5. Bundles.** `PUT /v1/vaults/{vault_id}/agents/{agent_id}/bundle` stores a bundle. It requires a session of the publisher. The server MUST reject it if the agent is not current, if `log_seq` and `log_hash` are not in its log, or with `409 stale_bundle` if the stored one has the same or a higher `log_seq` and its publisher is still a member. `GET` on the same path requires a session of that agent. The body limit for this request is 1.5 MiB. The server MUST delete a bundle when its agent is revoked.
- **SA-6. Use records.** `POST /v1/vaults/{vault_id}/agents/{agent_id}/records` appends up to 16 records to the agent's list, with a position for each. The same record sent again gives `200` and its old position. `GET ...?after={position}` requires a session of a member, and works also for a revoked agent. The server [deletes old records](#delete-old-records), and `GET` then returns the values that remain. The body limit for `POST` is 512 KiB, because 16 records of the largest size take 354,480 characters in base64url.
- **SA-7. Device changes.** Extend [approval](sync-protocol.md#approval), [notices](sync-protocol.md#notices), and INV-15 and INV-16 to `agent_set` and `agent_revoke`. Define when an `agent_set` is [the same change](#create-change-and-revoke-an-agent) after `head_mismatch`, and that its details need new encryption after an epoch change. Change the rule that a device revocation is the same change if the members are the same, because the [agents can differ](#revoke-a-device). Add `agent_revoke` to the list of unconfirmed members. Extend [device revocation](sync-protocol.md#device-revocation-and-key-rotation) with the agents that the device [added or changed](#revoke-a-device), and with the order in the batch.
- **SA-8. Client status.** Say that a Frozen or Incomplete client does not publish bundles by itself.
- **SA-9. Storage adapters.** Add the current agents to the snapshot and to the atomic change of an append. Add one replaceable bundle for each agent, with a conditional write, and one append-only list of records, whose old bytes the server can delete.
- **SA-10. Metadata, limits, and suites.** Add the [metadata](#what-the-server-learns), the rate limits, and AA-02, AA-05, AA-06, AA-11, AA-15, and AA-25. Someone MUST measure a 1 MiB bundle on Workers Free, because the server hashes the bytes to check the signature.
- **SA-11. Client storage.** Add to what the client stores for each vault: every agent with its newest `agent_set`, the revoked agent IDs, the checkpoints by author, the ones that a person set aside, and the [pending revocations](#revoke-an-agent).
- **SA-12. Roles.** Say that an agent is not a member, and that a member approves agents as well as devices.

The sync protocol already says that a new log contains [no agents](sync-protocol.md#agents-and-the-new-log).

## Rejected alternatives

[R-005](../empirical-research.md#r-005-how-can-an-agent-read-chosen-items-without-a-key-to-the-vault) has the sources.

- **Give the agent the vault key, and filter in the client or the server.** Bitwarden Secrets Manager gives each machine the organization's key and [checks the scope on the server](https://bitwarden.com/help/secret-decryption/). A hostile server or a changed client then breaks the scope.
- **Only whole vaults, as in 1Password.** People would have to move items between vaults, which gives each item a new ID and loses its history.
- **A long-lived key for each collection.** Item keys would be sealed to it, and the key would be wrapped to several agents. Every revocation would need a new collection key, new wraps for each item, and new packages for each remaining agent and device. A device revocation would need the same for every collection. A forgotten rotation would be a silent leak. This design would save space when many agents share one large scope.
- **Wrap each item key to each agent.** The files of the account are behind a lock and a sealed manifest, and change sets do not contain item keys. The agent would need a second index anyway.
- **Macaroons or Biscuits.** They let a holder narrow a token without the issuer, but a verifier must enforce the result. An offline agent with a file has no verifier. They could later restrict requests to the server.
- **Make each agent a device.** A member gets every vault key and can approve other devices.
- **A Merkle tree for the use log.** It gives short proofs for logs with millions of entries. Every device reads all records here, so a hash chain has the same effect with less code.
- **Put full use records in the operation log.** The log has no compaction. An agent that runs 200 commands a day would add about 54 MB a year, in records of 744 bytes. A checkpoint has 72 bytes for each agent.

## Decisions

On 2026-12-31 at 11:41 (America/Sao_Paulo), Guilherme accepted all 15 recommendations of this page as the defaults of version 1. [Issue #30](https://github.com/seirei-app/seirei-pass/issues/30) records them. No question with the prefix `AG` is open.

| ID | Decision | Reason and cost | Rules |
| --- | --- | --- | --- |
| AG-1 | A token lasts 90 days by default, and at most 1 year unless the person selects "no expiry" explicitly. | A shorter life limits a forgotten token but breaks jobs that nobody watches. | [Expiry](#expiry) |
| AG-2 | Agents cannot write to the vault in version 1. | Writing would let an injected agent replace passwords, and needs signed operations by agents. The cost is that an agent cannot save a credential that it creates. | [Scope](#scope) |
| AG-3 | In version 1, `seirei` neither talks to the running app nor unlocks the vault. It opens only bundles. | A prompt in a terminal that an agent controls would teach people to type the master password there. The cost is that a person also needs a token to use `seirei`. | [Client](cli.md) |
| AG-4 | Only the desktop app creates and revokes agents. | One screen shows each approval. The cost is that a server without a display cannot manage agents. | [Create, change, and revoke](#create-change-and-revoke-an-agent) |
| AG-5 | A token is stored in the operating system's credential store or in the person's job system. `seirei` never writes it to a file. | A token is a plaintext secret. BLOOD 0.0.30 supports only the macOS Keychain, so on Linux the person provides the token for each run. | [Token](cli.md#token) |
| AG-6 | An agent with the server source may work offline for 72 hours by default. | A longer time helps on a journey, and lets an honest client miss a revocation for longer. It never stops a thief. | [Agent details](#agent-details) |
| AG-7 | "Run only" is the default output policy. | It keeps secrets out of model transcripts by default. Some scripts need `read`, and the person must then allow any output. | [Agent details](#agent-details) |
| AG-8 | The limits start at 600 requests per hour and 1,000 use records per day for each agent. We revisit them after real use. | Low limits break busy jobs, and high ones cost storage. | [Rate limits](#rate-limits) |
| AG-9 | A scope may be a whole vault, with a warning. The limit of 1 MiB for a bundle stays. | Without whole vaults, automation breaks whenever someone adds an item. With them, a new item is exposed without another approval. | [Scope](#scope), [bundle content](#bundle-content) |
| AG-10 | A person's approval in the app for each use is not in version 1. It should come next. | It needs the app to run and a person to answer. | [Prompt-injected agents](#prompt-injected-agents) |
| AG-11 | Devices keep use records for one year, and the server keeps them for 90 days. Both delete them only below a checkpoint. | A longer time helps an investigation, and keeps more data about habits. | [Delete old records](#delete-old-records) |
| AG-12 | The app generates the agent's keys in version 1. An agent that makes its own keys comes later, as a second way. | The second way is safer for a permanent agent, because the secret never passes through the app or the clipboard. A job in a new container needs a ready token anyway. | [Keys](#keys) |
| AG-13 | The [required changes to the other specifications](#required-changes-to-other-specs) join version 1. | Nothing uses version 1 yet. A version 2 would need a migration and a rule for old clients. The cost is a larger first version. | [Required changes](#required-changes-to-other-specs) |
| AG-14 | The app offers the local source for an agent that runs as the same operating system user, with a warning that this does not contain a hostile agent. | Without it, a local agent needs a server, which breaks the local-first goal. | [Local source](#local-source) |
| AG-15 | Nobody can override the refusal to write a secret into a file. | Issue #27 says "never". A tool that needs a file needs a pipe or a memory file system. | [Output](cli.md#output) |
