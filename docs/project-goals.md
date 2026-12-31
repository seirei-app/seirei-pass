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

### Command-line client and agents

[Issue #27](https://github.com/seirei-app/seirei-pass/issues/27) and [issue #30](https://github.com/seirei-app/seirei-pass/issues/30) record these decisions.

- Seirei Pass gets a command-line client, `seirei`, for AI agents and automation. It reads an item or a field, starts a command with secrets in its environment, and fills in templates.
- The client never writes a plaintext secret to disk.
- Each agent has its own key and a scoped token for chosen vaults or items. A person can revoke it, and an audit log exists.
- In version 1, agents only read. Only the desktop app creates and revokes them.

The [agent access](specs/agent-access.md) and [command-line client](specs/cli.md) specifications define the design. Guilherme accepted its [defaults for version 1](specs/agent-access.md#decisions) on 2026-12-31.

### Repository

- The repository is public. It never contains secrets, credentials, personal data, or real vault data.
- The MIT license is planned. A separate change will add the license file.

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
- **V2.** Will the project also run a hosted sync server, or must people host their own?
- **V3.** What should happen when two devices edit the same item while offline?
- **V4.** Is the vault format a public, documented format that other tools can read?
- **V5.** How do people back up and export their data?

### Project

- **O1.** Answered. The MIT license is planned. See [the repository decisions](#repository).
- **O2.** Does the project accept outside contributions?
- **O3.** How are releases signed, distributed, and updated?
