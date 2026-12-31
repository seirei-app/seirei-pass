# Project goals

## Goal

Seirei Pass is a desktop password manager that is intended to replace 1Password. The desktop app will be written entirely in [BLOOD](https://github.com/anomalyco/blood). An optional sync server will be written in TypeScript.

The [design principles](design-principles.md) say how we build it. Security and correctness come before speed.

## What is decided

[Pull request #2](https://github.com/seirei-app/seirei-pass/pull/2) records these decisions.

### Desktop app

- The product is a desktop app that is intended to replace 1Password.
- The app is written entirely in BLOOD.
- The app is local-first. It works fully on the device with no server.

### Sync server

- Sync is optional.
- The sync server is written in TypeScript so that it runs on Cloudflare Workers, Vercel, and Docker. It is the only approved exception to BLOOD.
- People can host the server themselves on popular providers.
- The server is zero-knowledge, which here means that it never sees plaintext or keys.
- The app and the server share a written protocol specification and byte-level test vectors. They do not share code.

### Hosted sync server

[Issue #32](https://github.com/seirei-app/seirei-pass/issues/32) records these decisions, which Guilherme made on 2026-12-31. Nothing here is built yet.

- Seirei Pass will offer a paid, global, hosted sync server where people create accounts. It is for people who do not want to host their own. Self-hosting on Cloudflare, Vercel, or Docker stays available.
- Everything stays open source under the MIT license, except billing. The hosted server runs the same code from [`server/`](../server/README.md) as a self-hosted one, with a storage adapter for the hosted service.
- Only billing, which means payments and plans, lives in a separate private repository. It never touches vault data.
- During setup, the app offers the hosted server as a built-in choice that takes one tap. The person does not type a server address. To use a self-hosted server, the person enters its address.
- The hosted server is as untrusted as any other server, and the built-in address adds no trust. The [threat model](threat-model.md#hosted-server) covers the risks.

The [open questions](#hosting) and the [required changes to other specs](#required-changes-to-other-specs) list what is missing.

### Command-line client and agents

[Issue #27](https://github.com/seirei-app/seirei-pass/issues/27) and [issue #30](https://github.com/seirei-app/seirei-pass/issues/30) record these decisions.

- Seirei Pass gets a command-line client, `seirei`, for AI agents and automation. It reads an item or a field, starts a command with secrets in its environment, and fills in templates.
- The client never writes a plaintext secret to disk.
- Each agent has its own key and a scoped token for chosen vaults or items. A person can revoke it, and an audit log exists.
- In version 1, agents only read. Only the desktop app creates and revokes them.

The [agent access](specs/agent-access.md) and [command-line client](specs/cli.md) specifications define the design. Guilherme accepted its [defaults for version 1](specs/agent-access.md#decisions) on 2026-12-31.

### Repository

- The repository is public. It never contains secrets, credentials, personal data, or real vault data.
- The repository is under the [MIT license](../LICENSE).

Everything else is open, including which 1Password features the first version needs.

## Open questions for Guilherme

Only Guilherme can close these questions. Do not fill a gap with an assumption, and do not infer an answer from another language or product.

To close a question, replace it with the answer and a link to where Guilherme gave it. If the answer depends on evidence, also add an entry to the [research log](empirical-research.md). Keep the other IDs unchanged so that links to them stay correct.

### BLOOD

- **B1.** Answered. The [BLOOD repository](https://github.com/anomalyco/blood) is public and contains the documentation.
- **B2.** How do contributors get the compiler, and which version should this project use?
- **B3.** Must the desktop app's build scripts, tests, verification models, and installers also be written in BLOOD?
- **B4.** Can the app call operating system libraries or code in other languages? If it can, which uses are acceptable?
- **B5.** What can the type system enforce? For example, can it prevent a secret from being printed or copied?
- **B6.** What control does the language give over memory? Can the app erase a secret and know that no copy remains?
- **B7.** Which lint, format, and test tools exist? Which ones must this project build?
- **B8.** How does a project declare, pin, and review dependencies, if it can have any?
- **B9.** Can formal verification or simulation testing run on BLOOD code directly, or only on a separate model of the design?
- **B10.** Which operating systems and processor types can the compiler target?
- **B11.** How does a BLOOD program draw a desktop interface and support assistive technology?

### Product

- **P1.** What must the app do before Guilherme can stop using 1Password?
- **P2.** Who is the first version for: one person, a family, or a team?
- **P3.** Which operating systems come first?
- **P4.** Does the first version need browser autofill? If it does, how does that fit with an app written entirely in BLOOD?
- **P5.** Which item types come first: passwords, passkeys, one-time codes, notes, or files?
- **P6.** Must the app import data from 1Password? Which export format should it read?
- **P7.** Partly answered. AI agents and a command-line client are in scope, see [the decision](#command-line-client-and-agents). Still open: are mobile apps or a web app out of scope?

### Security

- **S1.** Answered. See the [threat model](threat-model.md), which [issue #5](https://github.com/seirei-app/seirei-pass/issues/5) requested. It covers a stolen disk and a sync server that withholds changes or returns old data. Malware on an unlocked computer is out of scope.
- **S2.** Where do cryptographic primitives come from? Is an audited implementation available to BLOOD code?
- **S3.** How does a person unlock the vault, and what happens if they forget the secret that unlocks it?
- **S4.** Who reviews the cryptography and the vault format before the app holds real passwords?
- **S5.** How should people report a vulnerability privately?

### Vault and sync

- **V1.** Does the first version include sync, or does sync come later?
- **V2.** Answered in [issue #32](https://github.com/seirei-app/seirei-pass/issues/32). Both: the project will run a paid hosted server, and people can host their own. See [the decision](#hosted-sync-server).
- **V3.** What should happen when two devices edit the same item while offline?
- **V4.** Is the vault format a public, documented format that other tools can read?
- **V5.** How do people back up and export their data?

### Hosting

The recommendations are proposals. None of them is decided until Guilherme accepts it. `HS-1` to `HS-8` are not the test cases `HS-01` to `HS-36` of the [hostile server suite](specs/sync-protocol.md#hostile-server-suite).

| ID | Question | Recommendation | Tradeoff |
| --- | --- | --- | --- |
| HS-1 | What identifies an account, and how does a person sign in? | An email address and a one-time code, with no account password. A person could reuse the master password as an account password, and the server would then receive it. | An email address often names the person, and whoever controls the mailbox controls the account. A random account number reveals less, but a person who loses it loses the paid account. |
| HS-2 | Which plans exist? | One plan for one person, at one price, with a published storage limit. Family and team plans wait until sharing exists. The price itself is open. | One plan is simple to explain and needs no usage data in billing. People who store little pay as much as people who store a lot. |
| HS-3 | Is there a free tier? | No. Offer a trial with an end date and no payment card. The app without sync and self-hosting stay free. | Fewer people try sync. A permanent free tier costs money for each account and attracts people who use it as free storage. |
| HS-4 | Where is the data stored? | One region at launch. Publish the region and every provider that handles the data. Do not promise a choice of region yet. | People far from the region wait longer, and people who need another region must host their own server. Several regions cost more to run, and each vault still needs one primary copy, because the storage contract forbids stale reads. |
| HS-5 | How do people export their data or move to another server? | The app moves a vault in both directions, with its history and its devices, at no charge. Export never needs the server, because each device has the complete vault. | Moving needs SH-4 below before launch. A [new log](specs/sync-protocol.md#what-the-client-does) on the other server needs less design, but the person must enroll every device again. |
| HS-6 | What happens when a payment fails or a plan ends? | The app keeps working. For 90 days, devices can still fetch and can still revoke a device, but cannot send edits. The server then deletes its copy, after repeated warnings. | The service stores data for 90 days without payment. Without the exception for revocation, a person who did not pay could not lock out a stolen device. |
| HS-7 | Who can delete the server's copy of a vault, and how fast? | The account holder, after a wait of 14 days in which they can cancel. It never deletes anything on a device. | A thief of the account cannot destroy the copy at once. A person who wants the data gone must wait. |
| HS-8 | What may billing know? | A random account reference, the email address for receipts, the plan, and the payment status. No vault ID, device ID, storage use, or sync time. | Support cannot see sync problems from a billing record, and prices cannot depend on use. |

### Project

- **O1.** Answered. The license is MIT. See [the repository decisions](#repository).
- **O2.** Does the project accept outside contributions?
- **O3.** How are releases signed, distributed, and updated?

## Required changes to other specs

The hosted server needs these changes to the [sync protocol](specs/sync-protocol.md). SH-5 also changes the [agent access](specs/agent-access.md) specification. This page does not make the changes, and nobody should build the hosted server before they exist.

- **SH-1. Accounts and device keys.** Say that an account decides only who may create vaults and how much they may store. It replaces the operator's single [admission token](specs/sync-protocol.md#create-a-vault), for example with a short-lived token for each account. The [device key](specs/sync-protocol.md#authentication) stays the only way to read or append. An account sign-in must not open a vault session, add a device, or recover a vault.
- **SH-2. Accounts and vaults.** The server stores which account pays for each vault. One account can have several vaults. This record must stay outside the signed log and must not affect [log validity](specs/sync-protocol.md#log-validity). Say whether a newly enrolled device must sign in to the account, or whether membership is enough. Add quotas, errors for a full or ended plan, and the deletion of a vault, which version 1 of the API and ST-6 do not allow.
- **SH-3. Metadata.** Add what the hosted server sees to the [metadata table](specs/sync-protocol.md#metadata): the account identifier, sign-in times, the plan status, and which vaults belong to one account. Say that this links a person to the device IDs, IP addresses, and sync times that are already in the table.
- **SH-4. Moving between servers.** Define a move that keeps the vault ID and every signed byte. Two rules are missing today, and a throwaway test against the server code confirmed both gaps. First, only the first device can copy a log, because the server returns `404` to every device that the copied part does not contain yet. Second, both servers accept new operations after the copy, which forks the log. The move must also cover unsent changes, devices that are offline during the move, agent tokens, which contain the server origin, and when the old copy may be deleted.
- **SH-5. Built-in address.** Four places say that the person configures, types, or enters the server origin: the [session protocol](specs/sync-protocol.md#session-protocol), [enrollment](specs/sync-protocol.md#device-enrollment), [recovery](specs/sync-protocol.md#restore-after-losing-every-device), and the [agent token](specs/agent-access.md#token). Allow the built-in address there too, if the person chose it. The address must be part of the app, not a value that the app downloads. An update must not change the server of an existing vault.
- **SH-6. Open question SY-1.** Record that V2 is answered.
