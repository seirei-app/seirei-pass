# Design principles

Seirei Pass holds people's passwords. A bug here can expose every account a person owns, or lock them out of all of them. These principles say how we build with that in mind.

They are based on the engineering philosophy of Lauren Tan ([@poteto](https://x.com/poteto)). The wording and the application to this project are ours. [Sources](#sources) lists the public material we read.

The only code so far is the [crypto binding](../crypto/README.md), the [vault core](../vault/README.md), and the start of the [sync server](../server/README.md). The project's automated checks are the ones in [`scripts/check`](../scripts/check). Everything else below describes how to work once the app exists. [Project goals](project-goals.md) lists what is still undecided.

## Security and correctness come before speed

When two goals conflict, use this order:

1. Keep secrets confidential, and keep vault data intact.
2. Behave correctly, including after a crash, a full disk, or an interrupted sync.
3. Be fast, and ship soon.

In practice:

- If the app cannot confirm that an operation is safe, it stops and reports an error. It does not guess.
- A faster design must keep every security and correctness property of the design it replaces. Record the evidence in the [research log](empirical-research.md).
- A deadline is not a reason to merge a change to cryptography, the vault format, or sync without its checks.
- Secrets never appear in logs, error messages, crash reports, or test fixtures. Tests use generated data, never a real vault.

## The app does not need a server or trust one with secrets

The desktop app is local-first. Every feature except sync works on the device with no server. If the sync server is slow, offline, or gone, people can still open and edit their vaults.

The optional sync server never sees plaintext or keys. The app encrypts vault data before the data leaves the device, and it never sends a key. If a feature needs the server to read vault data, do not build that feature.

The app is written in BLOOD and the server is written in TypeScript, so they share no code. They share two things instead:

- A written protocol specification says what each side sends and accepts.
- Byte-level test vectors give exact inputs and the exact bytes that each side must produce or accept.

Test both sides against the same vectors. If the two sides disagree about a byte, a test must fail before a vault is damaged. When you change the protocol, change the specification and the vectors in the same pull request.

## Shift left: turn rules into checks

A rule in a document works only when someone remembers it. A check works every time. When you want to write a rule down, first look for the earliest place that can enforce it:

1. **Types.** Make the wrong program impossible to write.
2. **Lint.** Reject a forbidden pattern before anything runs.
3. **Tests.** Fail when the behavior is wrong.
4. **Merge checks.** Run all of the above, plus checks on the repository itself, before a change reaches `main`.

Use prose only for a rule that needs judgment, and include an example of the failure it prevents. After a check enforces a rule, delete the prose copy.

When you fix a bug, add the check that would have caught it. When a reviewer gives the same correction twice, turn the correction into a check.

Which of these BLOOD can support is an [open question](project-goals.md#blood). Do not assume that a type feature, a linter, or a test runner exists.

### Where merge checks run

Merge checks run on a contributor's computer, not on a hosted service. They need the exact BLOOD version that [`workspace.blood`](../workspace.blood) pins. `blood toolchain install <version>` installs it next to other versions. BLOOD 0.0.30 needs Clang 16 or later on x86_64. On macOS arm64 and Linux arm64, it needs Apple Clang 17 or later, or Clang 18 or later.

Before you merge a pull request:

1. Bring the branch up to date with `main`, and commit your work.
2. Push the branch, open the pull request, and fill in its [Verification section](#prove-that-a-change-works).
3. Run `scripts/check --pr <number>` from the repository. Do not merge if it fails.
4. In the pull request, state which checks passed, on which commit, and on which machine.

`scripts/check` runs every merge check and exits with an error if one fails or cannot run. With `--pr`, it also checks the pull request. Add new merge checks to that script so that one command stays enough. To repeat only the check of the pull request, run `scripts/checks/pr-verification <number>`.

GitHub does not enforce this rule. The person who merges must confirm that the results are for the latest commit.

### Rules that still need a check

No check fully enforces these rules yet. Replace each one with a check when you can.

| Rule | Candidate check |
| --- | --- |
| The repository contains no secrets, personal data, or real vault data. | Secret scan before each commit. `scripts/check` already scans for secrets before each merge, but it cannot recognize personal data or vault data. |
| Secrets never reach logs or error messages. | A type that cannot be printed, if BLOOD allows one, or else a lint rule |
| Pasted output and captures contain no secret and no personal data. | The scans in the [privacy rules](#keep-the-proof-private), in the script that uploads them |
| The app works with no server. | Test run in `scripts/check` with the network disabled |

## Verify beyond example tests where failure costs most

An example test covers a case that someone thought of. The worst bugs in a password manager are in cases that nobody thought of, such as a sync that stops halfway through a write. For those areas, use a method that explores many cases:

- **Formal verification** checks every case within a stated scope. The scope can be a model of the design or the code itself.
- **Simulation testing** runs the real code against a simulated disk, network, and clock, and injects faults. A recorded seed makes each failure repeatable.
- **Generated-input testing** runs the real code on many random or malformed inputs.

These methods take time to build and maintain. Use them where a bug would harm people and example tests are unlikely to find it. Start with these three areas:

| Area | Example properties to check | Methods to consider first |
| --- | --- | --- |
| Cryptography | Output matches published test vectors. Decryption rejects data that someone altered. A nonce is never reused with the same key when the algorithm forbids reuse. | Published test vectors, generated inputs, and formal verification of protocols and key handling |
| Vault format | Reading a vault that the app wrote returns the same data. Malformed input produces an error and never a crash or partial data. A crash during a save leaves the old vault or the new vault, never a mixture. | Generated inputs and simulated disk faults |
| Sync | Devices that receive the same changes reach the same state. No accepted edit disappears without a notice to the user. Repeating an interrupted sync is safe. The server never receives plaintext or keys. | A model checker for the design, simulation testing for the code, and the shared test vectors for the protocol |

The properties are starting points. The final list depends on a threat model and on designs that do not exist yet.

For every such check:

- State the property in one plain sentence, and say what harm follows if it breaks.
- Break the code on purpose and confirm that the check fails. A check that nobody has seen fail proves nothing.
- Say what the check does not cover. A verified model says nothing about code that differs from the model.
- When the code changes, confirm that the check still describes it.

A login form or a settings screen rarely needs this work. Ordinary tests are enough there unless the code handles secrets.

## Prove that a change works

Every pull request that changes code shows the changed behavior running, at a named commit, with test data that was generated for it. The proof goes into the **Verification** section of the [pull request template](../.github/pull_request_template.md). It is an addition to the tests, the vectors, and the TLA+ model, and replaces none of them. "Tests pass" alone is not evidence. A test can pass while the program that people run is broken.

[`scripts/checks/pr-verification`](../scripts/checks/pr-verification) checks that the evidence is present and belongs to the last commit. It cannot tell whether the evidence is convincing. The reviewer decides that.

### Use one machine

Run the proof and `scripts/check` on one machine, and name it in the **Machine** line. Use any machine that is free and can run the change. We have several machines to do more work at the same time, not to repeat a run. No change needs a result, a capture, or a check from a second machine or a second operating system.

### Compare main and the branch

Run the same commands on `main` and on the branch, each in its own temporary worktree. Paste both results.

- A failure on `main` shows the bug only if a check of the behavior fails there. A broken build or a timeout is inconclusive.
- If the behavior does not exist on `main` yet, write `Not on main:` and what is missing. The result on the branch is then enough.
- After each push, run the proof again and update the head commit.
- If `main` pins an older BLOOD than the branch, set `BLOOD_TOOLCHAIN` to the version that `main` pins, and only for the commands on `main`. BLOOD 0.0.30 does not select an older version from a pin.

`scripts/prove <scenario>` will do this with one command. It does not exist yet. Until it does, run the commands by hand.

### Proof for each change type

The changed files decide the change type. The table in `scripts/checks/pr-verification` maps each path to one, and the check fails for a path that is not in the table. A pull request can have more than one type. It then shows the result of each one under a heading with the name of the type, such as `#### Sync server`.

| Change type | Proof |
| --- | --- |
| Crypto or vault format | Run the real code on a real disk: create, save, and reopen an account, and refuse a wrong password and a corrupted file. The scenarios will grow from [`vault/smoke`](../vault/smoke/main.blood). If the format changes, the branch must also open a vault that `main` created. The independent vectors stay required. |
| Sync server | Send HTTP requests to the real server on Node with SQLite, and reuse [`server/conformance`](../server/conformance/suite.ts). If the protocol changes, also run the [TLA+ model](../verification/tla/README.md) and show the counterexample that appears without the rule. |
| CLI | Run real commands on a test vault and record them with `script`. Show the output and the exit code of an allowed read, of an item outside the scope, and of a revoked token. Remove every secret from the recording, including test secrets, and paste it into a code block. |
| Extension | Control Chrome for Testing through the DevTools Protocol, as the [specification](specs/browser-extension.md#measurement) requires, and give its version. The first pull request with extension code replaces the placeholder `scripts/checks/extension-budget` with the real measurement. The timed limits count only on Guilherme's MacBook, so a pull request that must measure them runs all of its proof there. |
| Desktop UI | Attach one screenshot from before and one from after the change, both from the same machine. For an animation or a flow with several steps, add a short video without sound. |
| Repository tooling | Run the changed script, check, or model. Show it accept a good input and reject a bad one. This type covers `scripts/`, `.github/`, the models in `verification/`, and the settings of the tools. It is code, so it is never "Docs only". |
| Docs only | `scripts/check` and the usual review are enough. Only documentation can have this type. A Markdown file that a shell can run is a script. |

### Where to capture

Scripts make the captures on the machine that runs the proof. The preview tools of T3 Code show only its own browser, so they cannot capture the app.

- **macOS.** Use `screencapture` and `ffmpeg`, and capture only the window of the app.
- **arch-vm.** It has no display. It can run the proofs for crypto, the vault, the server, the CLI, and Chrome without a window. A proof of the desktop app can run there only after a pull request adds an isolated virtual display, such as Sway or Xvfb in a container.

### Keep the proof private

This repository is public, and so is everything attached to a pull request. A deleted file can live on in a cache.

- Use only vaults, accounts, and pages that you generated for the proof, with `HOME` set to an empty temporary directory. Never use real data, the Keychain, a real vault, or your own Chrome profile.
- Before you upload anything, scan it. Scan text with gitleaks. Scan each image and each frame of a video with text recognition and a QR code reader. Search the text and the results of those scans for the secrets that you generated. If a scan fails or cannot run, upload nothing.
- Attach captures with `gh pr edit <number> --attach <file>`. Never commit them. [`scripts/checks/proof-files`](../scripts/checks/proof-files) fails if a commit contains media or recorded output, also if a later commit deletes it.

## Decide from evidence

Record a decision in the [research log](empirical-research.md) when it depends on a claim that could be wrong, such as a performance number, a security property, or the behavior of another product. If nobody has the evidence, write the question down as open.

Verify the real thing before you call work done. Run the feature, read the stored bytes, or inspect the diff. A successful build is not proof that the feature works.

## Sources

- [pstack](https://github.com/cursor/plugins/blob/69cc6836c79e0fe9ec02748f638d76b2caf0f554/pstack/README.md), Lauren Tan's published engineering skills
- [Encode Lessons in Structure](https://github.com/cursor/plugins/blob/69cc6836c79e0fe9ec02748f638d76b2caf0f554/pstack/skills/principle-encode-lessons-in-structure/SKILL.md), on replacing instructions with checks
- [Verify and ship](https://github.com/cursor/plugins/blob/69cc6836c79e0fe9ec02748f638d76b2caf0f554/pstack/docs/guide/06-verify-and-ship.md), on when and how to use formal verification
- [Issue #1](https://github.com/seirei-app/seirei-pass/issues/1), which states the three principles this project starts from
- T3 Code's [verification rules](https://github.com/pingdotgg/t3code/blob/main/CONTRIBUTING.md#verification) and [`prove-scenario.ts`](https://github.com/pingdotgg/t3code/blob/main/scripts/prove-scenario.ts), the models for the proof in each pull request
