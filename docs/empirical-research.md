# Empirical research

This page is the log of decisions that depend on evidence. It lets a later reader see what we knew, how we knew it, and what would change our mind. The [design principles](design-principles.md#decide-from-evidence) say when a decision needs an entry.

## Add an entry

1. Copy the [template](#template) to the end of [Entries](#entries).
2. Give the entry the next free ID, starting at `R-001`.
3. Write the question and the deciding result before you collect evidence.
4. Fill in the evidence, and then the decision.
5. Add a row to the [log](#log).

Follow these rules:

- Record only what you ran or read. Never write an expected result as if it were an observed one.
- Give enough detail for another person to repeat the work.
- Label each claim as measured, sourced, or inferred.
- Include results that count against the decision.
- Remove secrets, personal data, and real vault data. Use generated data in experiments.
- If the evidence does not settle the question, set the status to `Inconclusive`.
- Do not rewrite a decided entry when new evidence changes the answer. Add a new entry, and mark the old one `Superseded by R-NNN`.

An entry has one of these statuses: `Open`, `Decided`, `Inconclusive`, or `Superseded by R-NNN`.

## Log

| ID | Date | Question | Status | Decision |
| --- | --- | --- | --- | --- |
| [R-001](#r-001-do-independent-ed25519-verifiers-agree-on-our-vectors) | 2026-12-30 | Do independent Ed25519 verifiers agree on our vectors? | Decided | Yes, with the wrapper. Merge the vectors. |
| [R-002](#r-002-does-the-sync-protocol-keep-its-promises-in-a-bounded-model) | 2026-12-30 | Does the sync protocol keep its promises in a bounded model? | Decided | Not as first written. Six fixes, and the old rules stay as runs that must fail. |
| [R-003](#r-003-does-a-comparison-with-one-device-make-it-safe-to-dismiss-a-fork-warning) | 2026-12-30 | Does a comparison with one device make it safe to dismiss a fork warning? | Superseded by R-004 | Yes for a fork with that device. No for a fork with a third device. |
| [R-004](#r-004-does-a-match-with-every-member-close-the-gap) | 2026-12-31 | Does a match with every member close the gap? | Decided | Yes, except for a fork with a revoked device. |
| [R-005](#r-005-how-can-an-agent-read-chosen-items-without-a-key-to-the-vault) | 2026-12-31 | How can an agent read chosen items without a key to the vault? | Decided | A signed bundle for each agent, with a new key each time. Guilherme accepted it with AG-1 to AG-15. |
| [R-006](#r-006-can-a-new-log-end-a-fork-warning-without-hiding-the-fork) | 2026-12-31 | Can a new log end a fork warning without hiding the fork? | Decided | Yes, with an approval, a new vault ID, an archive, and no automatic merge. |
| [R-007](#r-007-do-two-independent-implementations-of-the-vault-format-agree) | 2026-12-31 | Do two independent implementations of the vault format agree? | Decided | Yes, on all 821 vectors, after one rule was added. |
| [R-008](#r-008-does-a-power-loss-during-a-save-lose-data) | 2026-12-31 | Does a power loss during a save lose data? | Decided | Not on the simulated disk. No real power loss was tested. |
| [R-009](#r-009-which-argon2id-does-the-vault-core-use) | 2026-12-31 | Which Argon2id does the vault core use? | Decided | The one that `crypto.awslc` links. The cost still needs the measurement in F4. |
| [R-010](#r-010-what-does-blood-0028-not-do-for-the-vault-core) | 2026-12-31 | What does BLOOD 0.0.28 not do for the vault core? | Decided | Seven limits, each with what we did about it. |
| [R-011](#r-011-what-makes-a-password-manager-extension-slow-and-which-limits-can-ours-keep) | 2026-12-31 | What makes a password manager extension slow, and which limits can ours keep? | Decided | Large scripts in every frame, and watching every page change. A small detector and a vault that stays in the app. Guilherme answered EX-1 to EX-19, see R-012. |
| [R-012](#r-012-what-do-the-answers-to-ex-1-to-ex-19-need-from-browsers-and-operating-systems) | 2026-12-31 | What do the answers to EX-1 to EX-19 need from browsers and operating systems? | Decided | Host folders for each browser, copies that the app marks, and a search in memory. Arc no longer exists. Guilherme answered EX-20 to EX-29, see R-013. |
| [R-013](#r-013-can-one-submit-listener-notice-a-login) | 2026-12-31 | Can one submit listener notice a login? | Decided | Yes, for a form that the person sends. It misses pages without a form, and a stopped worker can lose the report. |
| [R-014](#r-014-does-blood-0029-change-what-the-vault-core-relies-on) | 2026-12-31 | Does BLOOD 0.0.29 change what the vault core relies on? | Decided | No change for the vault format. The seven limits of R-010 remain. `crypto.awslc` now checks Ed25519 keys. |
| [R-015](#r-015-does-the-website-index-answer-within-5-ms) | 2027-01-01 | Does the website index answer within 5 ms? | Decided | Yes, with at most 0.3 ms at p95 on a Linux computer. EB-23 is still not measured on its reference computer. |
| [R-016](#r-016-do-stored-websites-keep-the-index-within-5-ms) | 2027-01-01 | Do stored websites keep the index within 5 ms? | Decided | Yes, with at most 0.3 ms at p95 on the same Linux computer. Nothing changes. |
| [R-017](#r-017-does-blood-0030-change-the-cryptography-the-vault-format-or-the-wiping) | 2027-01-01 | Does BLOOD 0.0.30 change the cryptography, the vault format, or the wiping? | Decided | No. Both versions build the same release program, byte for byte. The app keeps its own Ed25519 checks. |
| [R-018](#r-018-can-a-pairing-that-was-reported-as-failed-or-removed-sign-again) | 2027-01-01 | Can a pairing that was reported as failed or removed sign again? | Decided | Not on the simulated disk, since a block file is on the disk first. Some failures have no answer, and the app reports them as unknown. |

## Entries

### R-001: Do independent Ed25519 verifiers agree on our vectors?

- Status: Decided
- Date: 2026-12-30
- Author: Claude Opus 5.6, for Guilherme
- Related: [issue #17](https://github.com/seirei-app/seirei-pass/issues/17), [Ed25519 verification rule](specs/sync-protocol.md#ed25519-verification-rule)

#### Question

Is every expected result in [`ed25519-verify.json`](specs/test-vectors/ed25519-verify.json) right? The app and the server must both pass this file, so a wrong vector would build the same mistake into both.

#### Deciding result

Merge the file only if a second implementation, which shares no cryptographic library with the first, gives every expected result. A native verifier may differ only where the platform table of the sync protocol predicts it.

#### Method

On macOS arm64:

1. A Python 3.15.2 script generated the 78 cases. It uses only the standard library and implements RFC 8032 and the rules K1 to K4 and S1 to S6 on plain integers. For each case that claims it, the script also checked that the signature satisfies the reduced, the unreduced, or only the cofactored equation.
2. The server's verifier ran every case. It uses WebCrypto in Node 26.8.1 (OpenSSL 3.5.7) with its own TypeScript key check, written without sight of the script.
3. The native verifiers ran the 58 cases that have a signature, without any wrapper: WebCrypto in Node 26.8.1, Bun 1.4.2, and Deno 2.7.14. `std.crypto.ed25519_verify` in BLOOD 0.0.28 ran the 55 of them whose key has 32 bytes, because its type allows no other length.

The script is not in the repository, because TypeScript is the only approved exception to BLOOD. The pull request contains it.

#### Evidence

- Measured: the server's verifier gives the expected result in all 78 cases.
- Measured: each native verifier accepts signatures that the rule rejects, and rejects none that the rule accepts.

| Verifier | Cases that it wrongly accepts |
| --- | --- |
| Node | ED-09 and ED-11 |
| Deno | ED-04, ED-06, ED-09, and ED-11 |
| Bun | ED-04, ED-05, ED-06, ED-09, and ED-11 |
| BLOOD `std.crypto` | ED-06 |

- Inferred: these are the gaps that the [platform table](specs/sync-protocol.md#how-to-implement-the-rule-on-each-platform) lists, so the vectors reach the cases that they were made for.

#### Limits

The native verifiers did not run ED-14, because WebCrypto and `std.crypto` offer no key check alone. The script and the server's verifier are the only two that agree on it. `crypto.awslc` and deployed Cloudflare Workers did not run.

#### Decision

The vectors are merged as they are, and `scripts/check` runs them against the server.

#### Revisit when

The app gets its own verifier, or the server runs on another platform.

### R-002: Does the sync protocol keep its promises in a bounded model?

- Status: Decided
- Date: 2026-12-30
- Author: Claude Opus 5.6, for Guilherme
- Related: [pull request #20](https://github.com/seirei-app/seirei-pass/pull/20), [issue #21](https://github.com/seirei-app/seirei-pass/issues/21), [invariants](specs/sync-protocol.md#invariants-for-the-tla-model), [the model](../verification/tla/README.md)

#### Question

Do INV-1 to INV-17 and the liveness property hold for the protocol as it is written? If not, is the rule wrong, or the promise? The app and the server will both be written from this text.

#### Deciding result

This entry was written after the first runs, so the rule below is the one that issue #21 set for the fixes, and not one from before the evidence.

- A counterexample that uses only steps that the specification allows is an error in the specification. Change the client rule if a client could have noticed. Change the promise only if no client could.
- Accept a fix only if a run with the fix passes, and a run with the old rule or the old wording still fails.
- A client that is not sure must show Incomplete, never Current.

#### Method

TLC from TLA+ tools 1.7.4 explored bounded models of the protocol with OpenJDK 21.0.13.1, on a MacBook with an Apple M4 Max. `scripts/checks/tla` repeats every run. The [model README](../verification/tla/README.md#bounds) lists the bounds.

#### Evidence

- Measured: with every rule on, TLC found a counterexample to the earlier text in six ways:

| Finding | Judgment | Fix |
| --- | --- | --- |
| A client ignored a head statement of a device that its own log had revoked, and missed a fork. | Wrong rule | It checks the statements of every device that its log ever added. |
| A client received a statement by a device that joined only on the other branch. It does not have the key. | Wrong promise | INV-2 (a) covers only signers that the client's log added. The client shows Incomplete for the others. |
| A client ignored a statement of an unknown device, added that device later, and then forked. | Missing rule | It keeps up to 1,024 statements of unknown devices in each vault, and checks them when its log adds the signer. A drop leaves the vault Incomplete. |
| A client had no room for a statement, and that one was the only evidence. | Wrong rule | It keeps the 63 statements with the lowest `seq` and the one with the highest, for each known device. It is Incomplete until it has compared the highest. |
| INV-14 failed for a change that was too large to send and that the user edited again. | Wrong wording | INV-14 names this case. |
| The liveness property failed for a change that is too large to send. | Wrong wording | The final outbox can hold such changes. |

- Measured: an independent review of the first draft of these fixes found more counterexamples with modified models. A client that throws away a "bad response" also throws away proof of a fork. A copy of a statement with a wrong signature could keep out the real one. "Restore the server's log" could end the frozen state in spite of the evidence. A client forgot an operation that arrived with a freezing reply or while it was frozen. The specification now closes all four. The review also found that a property used the client's own rule, so that a wrong client passed. The property now has its own definition.
- Measured: with the fixes, all runs with every rule pass. Each old rule and each old wording still fails.
- Measured: an honest server causes no false alarm when clients also check statements of revoked devices. This includes a thief who signs false statements with the key of a revoked device, because the server rejects a hash that is not in its log. Without that check in the server, a client freezes.
- Measured: with an honest server, no kept statement leaves a client Incomplete forever.
- Inferred: a match at the highest `seq` proves every dropped statement of the same device, because a correct device signs one history and each head commits to everything before it. A device whose key someone else also uses can break this.

#### Limits

The model is small. It uses limits of 1 and 2 instead of 64 and 1,024, and at most 4 devices exchange statements in one run. The model covers the design and no code. False statements that a member signs and a hostile server delivers are not in it.

#### Decision

The [sync protocol](specs/sync-protocol.md#statements-that-the-client-cannot-check-yet) has the fixes and the exact limits. The server does not change.

We rejected these alternatives:

- **Drop new statements and remember only that this happened.** The client would need a later statement from the server to become Current again. An honest server sends none for a revoked device. The kept statement with the highest `seq` needs no help from the server.
- **Let a newer statement of an unknown device replace an older one.** The client cannot check the signature, so a server could push out the real statement with an invented one.
- **Ignore unknown devices and stay Current.** This is what the earlier text did.

Whether a person can end the warning about an unknown device is open as [SY-14](specs/sync-protocol.md#open-questions).

#### Revisit when

The client exists and simulation tests can run the same scenarios with the real limits, or the answer to SY-14 changes a rule.

### R-003: Does a comparison with one device make it safe to dismiss a fork warning?

- Status: Superseded by R-004
- Date: 2026-12-30
- Author: Claude Opus 5.6, for Guilherme
- Related: [issue #23](https://github.com/seirei-app/seirei-pass/issues/23), [the rule](specs/sync-protocol.md#end-the-warning-about-an-unknown-device), [the model](../verification/tla/README.md#dismissal), SY-14, and SY-15

#### Question

A server can invent a statement by an unknown device, and the client then shows a warning that never ends. Guilherme decided that a person may dismiss it, but only after a direct comparison with another device. Which rules does that comparison need, so that a dismissal never hides a real fork?

#### Deciding result

Issue #23 and the request for this change set these rules before the first run:

- Accept the rules only if TLC finds no state in which a dismissal hides a fork with the compared device, and a run without the comparison does find a hidden fork.
- Keep a rule only if a run without it fails.
- Show that a client can become Current through a dismissal. The first result would otherwise mean nothing.
- If a match with an honest device can still hide a fork, report it with the shortest counterexample.

#### Method

TLC from TLA+ tools 1.7.4 with OpenJDK 21.0.13.1, on a MacBook with an Apple M4 Max. `scripts/checks/tla` repeats every run, except one that the evidence names. The [model README](../verification/tla/README.md#dismissal) lists the configs and results.

The results are those of commit `e299ee6`. R-004 changed the rule and the runs after that.

An independent review then tried to break the rules with changed copies of the model. Its findings are now rules and runs in the repository.

#### Evidence

- Measured: with the other founder as the only device that can enroll the signer, no dismissal hides a fork. `NoCurrentOnFork` holds without an exception.
- Measured: without the comparison, a client is Current on a fork after 10 states. Eight more rules each have a run that fails without them, and the [model README](../verification/tla/README.md#which-property-checks-which-invariant) lists them. The rules about a revoked, frozen, or restored device have no such run.
- Measured: a valid dismissal is possible after 4 states, and after 5 states if the client dropped a statement.
- Measured, against the decision: with three members, a match with an honest device can hide a fork with the third one. The shortest counterexample has 11 states. Device 3 enrolls device 4 on one branch, and device 1 is on the other. The server delivers a statement by device 4 to device 1. The user compares device 1 with device 2, whose log contains neither branch yet. Everything matches, and the user dismisses a real warning.
- Measured: whenever a dismissal hides such a fork, a member that the app named had an operation that the client did not have. A comparison with it would have prevented the dismissal.
- Measured, against the first draft: the review found two ways to hide a fork without naming the member behind it. A device that is ahead can know a member that the client does not know, and the draft allowed a dismissal then. The shortest counterexample has 16 states. The draft also left a member out of the list after an earlier match, although that member could have enrolled a device since. The dismissal now needs a device that is not ahead, and the list always has every other member.
- Measured, once and outside `scripts/checks/tla`: with the corrected rules, TLC found no error in the config of the 16-state counterexample, `DismissChain.cfg`. It explored all 6,359,800 distinct states in 11 minutes with 8 workers.
- Inferred: a match rules out a fork with the compared device because a correct device enrolls another one only from its own verified log.

#### Limits

The model has at most four devices that run the protocol, and at most two dismissals. Nobody is revoked in these runs, and no compared device is in the wrong hands. The model covers no code, no QR codes, and no cryptography. No run covers an earlier match without a dismissal. No person has tested whether the text on the screen is clear.

#### Decision

Guilherme decided that one direct comparison is required. The [sync protocol](specs/sync-protocol.md#end-the-warning-about-an-unknown-device) defines it. The app names every other member. The server does not change.

We rejected these alternatives:

- **Let the 40-digit code end the warning.** It has no signature, and the server can compute it.
- **Allow a dismissal when the other device is ahead.** The client would stay Incomplete until its log contains the other head, so this is safe for a fork with that device. But the app could not name every member that may be behind the warning.
- **Delete a dismissed statement.** The log can add its signer later, and the statement is then proof of a fork.

Whether a dismissal should need a match with every other member is open as [SY-15](specs/sync-protocol.md#open-questions).

#### Revisit when

Guilherme answers SY-15, or the app has a comparison screen that people can test.

### R-004: Does a match with every member close the gap?

- Status: Decided
- Date: 2026-12-31
- Author: Claude Opus 5.6, for Guilherme
- Related: [pull request #24](https://github.com/seirei-app/seirei-pass/pull/24), [the rule](specs/sync-protocol.md#which-matches-count), [the model](../verification/tla/README.md#dismissal), SY-15, and SY-16

#### Question

[R-003](#r-003-does-a-comparison-with-one-device-make-it-safe-to-dismiss-a-fork-warning) found that a match with one device can hide a fork with a third one. Guilherme then decided that a dismissal needs a match with every current member, and that a lost device must be revoked first. Does this close the gap, and how do several comparisons at different times combine?

#### Deciding result

The request for this change set the first three rules before the first run. The fourth is the rule of R-003.

- The counterexample of R-003 must come back when the model selects the old rule, and must be gone with the new one.
- A valid dismissal must be possible with several members, and after the revocation of a lost member, but not before it.
- If a fork can still stay hidden, name the case exactly, with the shortest counterexample.
- Keep a rule only if a run without it fails, or say that no run needs it.

#### Method

TLC from TLA+ tools 1.7.4 with OpenJDK 21.0.13.1, on a MacBook with an Apple M4 Max. `scripts/checks/tla` repeats every run, except one that the evidence names. An independent review tested the runs with changed copies of the model. In the changed model, matches add up over time, and the dismissal is a step of its own.

#### Evidence

- Measured: with the old rule, `one-member` finds the hidden fork of R-003. It has 12 states instead of 11, because the dismissal is now a separate step.
- Measured: with the new rule, `NoCurrentOnFork` holds in every config that revokes nobody. This includes three founders, a full store, and a new member that joins between two comparisons.
- Measured: a dismissal is possible after matches with two members (7 states), and after the revocation of a lost member (8 states). No dismissal happens before that revocation.
- Measured, against the rule as a complete solution: a fork with a revoked device can stay hidden. The shortest counterexample, `hs-35`, has 12 states. A current member can join the hidden branch after its match. INV-18 now says that a revoked device always signed a part of such a branch, and this holds in every passing run.
- Measured: "every other member" alone is not enough. A client that revoked the only other device has no other member, so it could dismiss a real warning without any comparison. The shortest counterexample, `inv-18-nobody`, has 10 states. A dismissal therefore needs at least one match.
- Measured: matches from before a new statement, or before a new drop, must not count. `inv-18-later` and `inv-18-drop` hide a fork without this rule.
- Measured, once and outside `scripts/checks/tla`: with every rule on, TLC found no error in `DismissChain.cfg`, in which device 1 does not know the enrolling device at first. It explored all 1,425,952 distinct states in about 2 minutes with 12 workers.
- Measured: the review found that no run noticed a client that skips every comparison after a revocation. `dismiss-member` now covers this. It also led to `inv-18-new` and to `DismissalNeedsMember`.
- Not needed by any run: a freeze discards every match. The specification keeps this rule as a precaution.
- Inferred: the time between two comparisons does not matter. Whoever enrolled the first unknown device on a hidden branch knew that operation before the statement arrived, and each request that counts is later than the statement.

#### Limits

The model has at most four devices that run the protocol, and at most two dismissals. No member is in the wrong hands, and no device comes from an old copy. The model covers no code, no QR codes, and no cryptography. Nobody has tested whether people finish several comparisons, or revoke a device only to end the warning.

#### Decision

Guilherme decided that every current member must match, and that a lost device must be revoked first. The [sync protocol](specs/sync-protocol.md#which-matches-count) defines how the matches combine. The server does not change.

We rejected these alternatives:

- **Count a match for each statement separately.** A new statement would then not discard older matches for older statements. The client stays Incomplete in both cases until every member matches again, so the extra state has no use.
- **Give a match a maximum age.** No run needs it, and it would make it harder to compare devices in different places.
- **Let the last device dismiss the warning with no comparison.** It would hide the fork of `inv-18-nobody`. What such a person can do is open as [SY-16](specs/sync-protocol.md#open-questions).

#### Revisit when

Guilherme answers SY-16, or the app has a comparison screen that people can test.

### R-005: How can an agent read chosen items without a key to the vault?

- Status: Decided
- Date: 2026-12-31
- Author: Claude Opus 5.6, for Guilherme
- Related: [issue #27](https://github.com/seirei-app/seirei-pass/issues/27), [agent access](specs/agent-access.md), [command-line client](specs/cli.md), [the models](../verification/tla/agent-access.md), AG-1 to AG-15

#### Question

Guilherme decided that agents get scoped tokens, a revocation, and an audit log. Which key structure enforces the scope, what must a revocation change, and what can an honest audit log promise? The app, the client, and the server will all be written from the answer.

#### Deciding result

Issue #27 set the first two rules. We wrote the third before the first run.

- The scope must hold against an agent that has every file and the server's help. A design in which a server or a client filters is rejected.
- After a revocation, no later version may become readable for the agent. If a case remains, name it exactly.
- Keep a rule only if a run without it fails, or say that no run needs it.

#### Method

- We read the public documentation, standards, and papers below on 2026-12-31. We did not test the products.
- We read the BLOOD source at tag `v0.0.28`, and ran none of it.
- TLC from TLA+ tools 1.7.4 with OpenJDK 21.0.13.1 checked two bounded models, on a computer with an Apple M4 Max. `scripts/checks/tla` repeats every run.
- An independent review then attacked the first draft of the specification and changed copies of the models. Its findings are now rules, runs, or stated limits.

#### Evidence

Secrets for machines:

- Sourced: a 1Password service account token contains the keys that [unlock the account's keyset](https://www.1password.dev/service-accounts/security/). Access is for whole vaults, and it [cannot be changed after creation](https://www.1password.dev/service-accounts/manage-service-accounts). Requests have [hourly and daily limits](https://www.1password.dev/service-accounts/rate-limits/).
- Sourced: `op run` gives secrets to a child process as environment variables, and [conceals them in its output by default](https://www.1password.dev/cli/reference/commands/run/).
- Sourced: with a Bitwarden Secrets Manager access token, a machine decrypts [the organization's symmetric key](https://bitwarden.com/help/secret-decryption/), and the server decides which data the machine gets. Inferred: the scope of one machine then depends on the server. This is the policy-only design that our first rule rejects.
- Sourced: after a revocation, a Bitwarden machine that already logged in can [continue for up to one hour](https://bitwarden.com/help/access-tokens/).

Keys and tokens:

- Sourced: [age](https://github.com/C2SP/C2SP/blob/main/age.md) encrypts each file with a new file key and wraps it to each recipient. It forbids the reuse of a file key. A bundle does the same for one recipient.
- Sourced: HPKE base mode does not authenticate the sender, has no replay protection, and has [no forward secrecy](https://www.rfc-editor.org/rfc/rfc9180.html#section-9.7.4) if the recipient's key leaks. A bundle therefore needs a signature and a position, and a leaked token opens every old bundle.
- Sourced: [macaroons](https://research.google.com/pubs/archive/41892.pdf) are bearer credentials whose holder can add restrictions, and [Biscuit](https://github.com/eclipse-biscuit/biscuit/blob/main/SPECIFICATIONS.md) does this with public keys. Both need a verifier that enforces the restrictions. Inferred: they cannot limit an agent that decrypts a file offline.
- Sourced: GitHub gave its tokens [a prefix and a checksum](https://blog.github.com/engineering/platform-security/behind-githubs-new-authentication-token-formats/) so that scanners recognize them.

Audit logs:

- Sourced: Crosby and Wallach describe [tamper-evident logs](https://www.usenix.org/legacy/event/sec09/tech/full_papers/crosby.pdf) with an untrusted logger. Without audits, clients cannot detect a logger that drops events, removes events that nobody audited, or forks the log. The commitments must reach the auditors.
- Sourced: Certificate Transparency uses signed tree heads, and says that a log can [show different views to different clients](https://www.rfc-editor.org/rfc/rfc9162.html#section-1) unless they compare them. Inferred: our operation log already gives all devices one signed order, so a checkpoint in it needs no other witness.

Agents and processes:

- Sourced: the NCSC says that prompt injection ["may never be totally mitigated"](https://www.ncsc.gov.uk/blog-post/prompt-injection-is-not-sql-injection), and OWASP says that ["no reliable prevention mechanism exists today"](https://genai.owasp.org/llm2026/llm012026-prompt-injection/). Both recommend few privileges.
- Sourced: `/proc/<pid>/environ` holds [the initial environment](https://man7.org/linux/man-pages/man5/proc_pid_environ.5.html) of a process, also after the process changes it. Child processes [inherit variables](https://systemd.io/CREDENTIALS/).
- Sourced: BLOOD 0.0.28 can replace a child's environment and the current process. It has a credential store only for macOS. We found no way to turn off core dumps. The [client's page](specs/cli.md#what-blood-provides) links the source.

The models:

- Measured: with every rule on, TLC found no error in the eight configs of the two models.
- Measured: each of the 21 runs that remove a rule fails. They include a scope that only the client enforces (2 states), an agent with the vault key (2 states), and a revocation after which devices keep sealing to the agent (5 states).
- Measured, against the first idea: it is not enough to stop sealing to a revoked agent. If a server bundle also holds unsent edits, a device that does not know of the revocation leaks a later version (`ag-inv-2-outbox`, 5 states). Server bundles therefore hold only what the log holds.
- Measured, against the first idea: revoking the agents that a stolen device added is not enough. The device can widen the scope of an agent that someone else added (`ag-inv-5-changed`, 7 states).
- Measured: a client must check that the signer of a bundle is a member now. A check at the position that the bundle claims accepts a revoked device (`ag-inv-6`, 6 states).
- Measured, against the first draft: the review found that "no later version is readable, even with a hostile server" was false. The server can accept an edit on a hidden branch (`ag-limit-fork`, 6 states). The specification now states this limit. The first model could not show it, because its log could not fork.
- Measured, against the first draft: a device revocation that is retried after a lost race missed an agent that the stolen device added in between (`ag-inv-5-retry`, 6 states).
- Measured, against the first draft: a thief with the token could fill a gap that the server made in a chain of records (`ag-inv-10-false`, 5 states). A client that dropped a bundle could accept an older one (`ag-inv-7-dropped`, 10 states).
- Inferred, against the first draft: one false checkpoint by a stolen device could stop all later checkpoints for an agent. Checkpoints are now ordered for each author. No model covers this.
- Measured, accepted: with a local store, an unsent edit can reach an agent that another device has revoked (`ag-limit-local`, 5 states). The server can hide the newest use records (`ag-limit-tail`, 5 states).

#### Limits

The models are small, and they assume perfect cryptography. The fixes after the review did not get a second review. They cover no code, no expiry, and no rate limit. We read what the products say about themselves, which can be incomplete or out of date. Nobody has tested the client's interface with people or agents. No model covers what an agent does with a secret in its scope.

#### Decision

Guilherme accepted the specification's defaults, AG-1 to AG-15, on 2026-12-31 in [issue #30](https://github.com/seirei-app/seirei-pass/issues/30). An agent gets a bundle: a signed copy of the items in its scope, sealed with a new key that is wrapped to the agent's public key. Agents and their revocations are operations in the log. The exposure list comes from the log, and the use log is a separate, weaker statement by the agent's client.

The [specification](specs/agent-access.md#rejected-alternatives) lists the rejected alternatives. The main one is a long-lived key for each collection. It needs a rotation after each revocation of an agent or a device, and a forgotten one leaks silently.

#### Revisit when

Agents get write access (AG-2) or an approval for each use (AG-10), real use shows that the limits of AG-8 or AG-9 are wrong, many agents need the same large scope, or an implementation shows that whole bundles are too slow.

### R-006: Can a new log end a fork warning without hiding the fork?

- Status: Decided
- Date: 2026-12-31
- Author: Claude Opus 5.6, for Guilherme
- Related: [issue #25](https://github.com/seirei-app/seirei-pass/issues/25), [the rule](specs/sync-protocol.md#starting-a-new-log), [the model](../verification/tla/README.md#new-log), SY-16, and SY-17

#### Question

Guilherme decided that a user can leave the lasting fork warning by starting a new log from one device, without any other device. Which rules does the new log need, so that it neither hides the fork, nor takes in the other branch without a notice, nor loses a change?

#### Deciding result

Issue #25 set the first three rules before the first run. The fourth is the rule of R-003.

- The client must never show Current on the old log after a fork, and a new log must never take in the forked branch silently.
- An unsafe variant must fail, for example one that merges without the user or that ends the warning on the server's word.
- Starting a new log must be reachable, also for the only device that is left.
- Keep a rule only if a run without it fails, or say that no run needs it.

#### Method

TLC from TLA+ tools 1.7.4 with OpenJDK 21.0.13.1, on a MacBook with an Apple M4 Max. `scripts/checks/tla` repeats every run, except the changed models that the evidence names. An independent review then tried to break the text and the model. The [model README](../verification/tla/README.md#new-log) lists the configs.

#### Evidence

- Measured: with every rule on, the invariants hold in all five new configs. They cover a real fork, a warning about a device on another branch, a device that is the only member left, an old log with an agent, and a revoked device.
- Measured: a client is Current in a new log after a real fork (8 states). The only member left can start a new log and then enroll another device (10 states).
- Measured: a client that drops its evidence on the server's word continues on a fork. The shortest counterexample has 8 states.
- Measured: the master password alone is not enough. A client that asks for it and then stays on the old log also continues on a fork, in 8 states. The approval protects against a person at an unlocked app, and only the new log ends the fork.
- Measured: a new log takes in the other branch if the client copies versions from its evidence (10 states), or if a device adds its archive when it enrolls again (14 states).
- Measured: a device loses a change if the start leaves out the outbox (4 states), or if an enrollment does not archive the old vault (10 states).
- Measured, against the first draft: the review found that two properties were too weak. One compared only the `change_id` of each version, so a client that emptied every item passed. The other trusted the archive that the client writes itself, so a client that also put a foreign version there passed. The properties now compare whole versions with a record that no client rule reads, and both wrong clients fail in changed copies of the model.
- Measured, against the first draft: a server can keep a client Incomplete on a real fork with a statement of a known member. The draft offered a new log only when the client was frozen or the device was unknown. The client now offers it in every status except Current.
- Inferred, against the first draft: the review found two more holes in the text that the model cannot show. A failed enrollment locked a device out, because the log never accepts its `device_id` twice. Turning sync off removed the warning and the evidence without a password. The specification now has a rule for each.
- Inferred, against the second draft: a second review read those fixes and found six more gaps in the text. The worst one let an enrollment overwrite the state of a frozen device. A device now refuses to enroll in a log that it already has or that it left. No run covers this.
- Measured: the [agent access specification](specs/agent-access.md#after-a-restore-or-a-new-log) requires that a new log has no agents. A client that signs an old agent into the new log again fails (`inv-17-agent`, 8 states), and a user can create a new agent there (9 states).
- Inferred: a new log does not revoke the old agents. A device that is still on the old log can go on publishing for them, and no rule on the starting device can stop that.
- Not tested by any run: a device does not reply to a comparison about a log that it left. The specification has this rule because the user then learns that a new log exists.
- Inferred, against the new log as a complete solution: a hostile server can start a warning in the new log at once, because an invented statement costs nothing. The user has to change or leave the server to end this.
- Inferred: a new log does not remove someone who copied the device keys, because the new `genesis` wraps the vault key for the same key-agreement key.

#### Limits

The model has one new log, at most four devices, and one edit. It has no honest server together with a new log. It covers no code, no cryptography, and no crash inside the one atomic write that VF-6 requires. Nobody has tested whether people understand the list of versions that a new log lacks.

#### Decision

Guilherme decided that a new log from one device ends the warning. The [sync protocol](specs/sync-protocol.md#starting-a-new-log) defines the rules. The server does not change.

We rejected these alternatives:

- **Let the last device dismiss the warning with its password.** This is the variant that hides the fork above.
- **Announce the new log in the old one.** A frozen client must not append. One stolen member could also move every other device to a log of its own.
- **Let a device add its own unsent changes when it enrolls again.** They were made on top of a branch that the user may not want. The app lists them, and the user decides.
- **Recognize the new log by a `change_id` that both logs have.** This needs no new field, but it misses a device whose log has no version in common with the new one. The enrollment reply names the replaced vaults instead, and the enrollment code already protects it.
- **Keep archives in backup files.** The backup format has no mark for an archive, so a restore would make the old vault active again. The app says instead which versions are in no backup.
- **Copy the agents into the new log.** The user would keep the tokens, but would also keep an agent that a stolen device added. The token also pins a position in the old log.
- **Replace the device keys too.** One key pair serves every vault on the device, so this would remove the device from all its other logs.

An independent witness that signs log heads is deferred as [SY-17](specs/sync-protocol.md#open-questions).

#### Revisit when

The app has an enrollment screen that people can test, or Guilherme takes up SY-17.

### R-007: Do two independent implementations of the vault format agree?

- Status: Decided
- Date: 2026-12-31
- Author: Claude Opus 5.6, for Guilherme
- Related: [issue #26](https://github.com/seirei-app/seirei-pass/issues/26), [the vectors](specs/test-vectors/README.md#how-the-vault-vectors-were-made), [vault core](../vault/README.md)

#### Question

Does the text of the vault format give one answer for every byte and every error? If two people read it differently, one of them writes files that the other cannot open.

#### Deciding result

Merge the vectors only if both implementations give every expected result, and each expected result comes from the specification. If they disagree, the specification is wrong or unclear, and it changes.

#### Method

One agent wrote the BLOOD package. Another agent wrote a Python script from the specification alone, without reading the BLOOD code. They shared one file, which fixes the JSON field names and says which operation checks which rule. The test vectors README now contains it.

The script ran with Python 3.14.4, `cryptography` 46.0.3, OpenSSL 3.5.4, and Unicode 16.0.0. The vault core uses AWS-LC 5.19.0 and the reference Argon2 library. Both ran on macOS arm64.

#### Evidence

- Measured: the vault core gives the expected result in all 821 cases.
- Measured: a second run of the script wrote the same bytes.
- Measured: when every expected result was changed, the BLOOD test reported all 821 cases.
- Measured, against the specification: the implementations read one rule differently. Python rejected an `epoch` of 0 in a manifest entry, and BLOOD accepted it. The specification did not say which is right.
- Observed: the author of the script also found that the specification did not say whether a checksum comes before or after the check for trailing bytes.

#### Limits

Both authors are the same AI model, so they can share a mistake that the text invites. The vectors do not cover sync values and backup files. Agreement does not show that the construction is secure.

#### Decision

The vectors are merged. An `epoch` in a manifest entry is not 0, and checksums come after the trailing bytes.

#### Revisit when

A TypeScript implementation exists, or a person reviews the format for question S4.

### R-008: Does a power loss during a save lose data?

- Status: Decided
- Date: 2026-12-31
- Author: Claude Opus 5.6, for Guilherme
- Related: [commit protocol](specs/vault-format.md#commit-protocol), [`crash_tests.blood`](../vault/crash_tests.blood), [`fault_tests.blood`](../vault/fault_tests.blood)

#### Question

The commit protocol promises the old state or the new state after a crash at any step. Does the code keep that promise?

#### Deciding result

- After a power loss at any step, the account opens without damage in exactly the old or the new state. If the save reported success, it is the new state.
- A commit that is wrong on purpose must fail the same check. Without that, a passing check means nothing.

#### Method

`std.sim.SimFs` in BLOOD 0.0.28 simulates a disk that loses or tears everything that was not flushed. `sim_fs_cut_sweep` cuts the power before and after each write, flush, rename, and deletion, with 16 random seeds each. The tests sweep the first commit and a later save. They also sweep the open after each interrupted save, which is a second power loss during recovery. Another test makes each call of a save fail once, or fail from then on, and compares the result with the disk.

#### Evidence

- Measured: every sweep passes. The first commit and the later save each have more than 30 steps, and the recovery sweeps ran 32,448 checks.
- Measured: the sweeps fail for a commit that never flushes a file, for one that never flushes a directory, and for a cleanup that runs before the new head is durable.
- Measured: a failed save keeps every edit in memory, and a second `save` writes them.
- Measured: a full disk at any point of a save leaves the old state.
- Measured, against the first tests: an independent review moved the cleanup before the durability check in three places, and every test still passed. In its own test, 6 of 16 power losses then damaged the account. The code was right, but no test protected it. Each of the three changes now fails a test.
- Measured, against the first code: the same review found that a second `save` could report `Unconfirmed` for edits that it never wrote. It now reports `Failed`.

#### Limits

The simulated disk follows a model. It makes each new directory durable at once, so the sweeps cannot miss the flush of its parent. A separate test records those flushes. The disk also cannot show whether `F_FULLFSYNC` reaches the storage of a real drive, and it has no file modes. Nobody cut the power of a real computer. The tests ran on macOS only.

#### Decision

The commit protocol stays as it is.

#### Revisit when

The app supports another operating system, or someone can test with a real power loss.

### R-009: Which Argon2id does the vault core use?

- Status: Decided
- Date: 2026-12-31
- Author: Claude Opus 5.6, for Guilherme
- Related: [issue #26](https://github.com/seirei-app/seirei-pass/issues/26), [decisions](specs/vault-format.md#decisions), [F4](specs/vault-format.md#open-questions-for-guilherme)

#### Question

Guilherme decided on the reference library in C, pinned by commit and SHA-256. Should the app bind it again, or use the copy inside `crypto.awslc`?

#### Deciding result

Use the copy in `crypto.awslc` if its commit is known, its bytes are pinned, and it gives the result of RFC 9106. Otherwise, build our own.

#### Method

We read `metadata.json` in the macOS arm64 archive that `crypto.awslc` pins (SHA-256 `b9ff7f1cbf1bcceb60e4c78c48d214957379593a1989ffe4d21de87d210dc942`). [`vault/argon2_rfc`](../vault/argon2_rfc/rfc9106_tests.blood) links the same archive and runs the vector of RFC 9106, section 5.3. The `kdf` vectors compare `crypto.awslc` with OpenSSL 3.5.4.

The times come from a release build on a MacBook with an Apple M4 Max and 36 GB of memory, with 256 MiB, 3 passes, and 1 lane. Other work was running at the same time.

#### Evidence

- Sourced: the metadata names `phc-winner-argon2` tag `20190702`, commit `62358ba2123abd17fccf2a108a301d4b52c01a7c`.
- Measured: the library gives the tag of RFC 9106, with the secret value and the associated data.
- Measured: `crypto.awslc` and OpenSSL agree on every `kdf` case, also at both bounds of each parameter.
- Measured: opening an account took 322 to 329 ms in 2 runs. Nearly all of it is Argon2id, which took 328 ms alone in one run. A third run took 987 ms, while many other processes used the computer.

#### Limits

We did not build the library from source and compare it with the archive. The commit is the statement of the archive's author. The Linux archives did not run. This computer is fast, so the times say nothing about the slowest computer that the app will support.

#### Decision

The app uses the copy in `crypto.awslc`. A second binding would link the same code twice. `parallelism` is 1, because `crypto.awslc` computes all lanes on one thread. More lanes would help only an attacker.

Guilherme approved 256 MiB and 3 passes for now. F4 stays open until someone measures the slowest supported computer.

#### Revisit when

`crypto.awslc` pins another archive, or F4 has its measurement.

### R-010: What does BLOOD 0.0.28 not do for the vault core?

- Status: Decided
- Date: 2026-12-31
- Author: Claude Opus 5.6, for Guilherme
- Related: [vault core](../vault/README.md), [secrets in memory](specs/vault-format.md#secrets-in-memory)

#### Question

Which limits of the language and its library can weaken a promise of the vault format, or surprise the next author?

#### Deciding result

If a limit weakens a promise, change the code so that the promise holds, or name the gap in the [README](../vault/README.md#limits).

#### Method

We read the source at tag `v0.0.28` and wrote the vault core with it.

#### Evidence

| Limit | Kind | What we did |
| --- | --- | --- |
| `Fs.sync_dir_os` reports success on a filesystem that cannot flush a directory. | Sourced | Each directory is opened and flushed with `Fs.sync`, which reports the error. A test covers it. |
| `Fs.sync` uses `fsync` if the filesystem has no `F_FULLFSYNC`, and does not say so. | Sourced | Nothing. The README names the gap. |
| `std` offers no plain `fsync` on macOS, only `F_FULLFSYNC` or a barrier. | Sourced | Every flush is `F_FULLFSYNC`. |
| `OpenHow` refuses a symbolic link only in the last part of a path. | Sourced | Each directory of the account is checked before its use. The README names the race that remains. |
| A `str` cannot be the content of a `Secret`. | Sourced | All text of an item is `Vec<u8>` with checked UTF-8. |
| `std.crypto.SecretStruct` asks for a type that cannot be cloned, but every plain struct can be. | Measured | The item types contain a `Cell`, which has no `clone`. |
| A package that leaves out `allow_ffi` for a dependency makes the check of that dependency fail. | Measured | Every package in the workspace names it. |

`SimFs` and `pkg/verify` did what the tests needed, so the project has no simulator or property test library of its own.

#### Limits

This list has only what this work met. It is not a review of `std`.

#### Decision

BLOOD 0.0.28 is enough for the vault core on macOS.

#### Revisit when

The project moves to another BLOOD release, or supports another operating system.

### R-011: What makes a password manager extension slow, and which limits can ours keep?

- Status: Decided
- Date: 2026-12-31
- Author: Claude Opus 5.6, for Guilherme
- Related: [issue #29](https://github.com/seirei-app/seirei-pass/issues/29), [browser extension](specs/browser-extension.md), EX-1 to EX-19

#### Question

Guilherme wants a Chrome extension that is very fast, because slowness is one of the biggest complaints about 1Password's. What costs the time in such an extension, what do the other products do, and which numbers can we promise and check?

#### Deciding result

We wrote this entry after the runs, so these rules are the ones that we applied and not ones from before the evidence. The second rule changed the design: a detector in every frame was the first idea.

- Avoid a technique if a vendor or a measurement shows that it costs time on pages without a login field.
- Set a limit only if a throwaway program with the same structure stays below it. Otherwise change the design or the limit.
- If the native messaging path takes more than 20 ms at the median, the menu needs a cache in the extension.

#### Method

- We read the public pages, issues, and pull requests below on 2026-12-31.
- We downloaded the packages of 1Password 8.12.51.2, Bitwarden 2026.11.3, and Proton Pass 1.46.0 from the Chrome Web Store, read their manifests, and compressed their files with `gzip -9`.
- We loaded 1Password and Proton Pass into Chrome for Testing 153.0.8010.12, headless, with a new profile, no account, and no internet. A script listed the extension scripts in each frame, and measured page loads from traces.
- An independent review then attacked the first draft of the specification and tested it in the same browser. A second reviewer, who had written none of it, checked the fixes. The findings of both are now rules, limits, or scenarios.
- We wrote throwaway programs with the structure of the specification: a detector of 547 bytes after compression, a worker, a menu in an extension frame, a host in BLOOD 0.0.28, and a stand-in app in Node 26.8.1. The host and the app talk over a Unix socket. Nothing is encrypted, and the app answers with 5 fixed matches.
- The computer has an Apple M4 Max and macOS 27.0. **It was not quiet.** Other checks ran on it, with load averages between 24 and 613. The programs are not in the repository, because the extension does not exist yet.

#### Evidence

Why extensions feel slow:

- Sourced: DebugBear measured 5,000 extensions. 86% add [less than 50 ms of CPU time](https://www.debugbear.com/blog/chrome-extensions-website-performance) to a simple page, and 1.7% add more than 500 ms. It names less code on each page, no `document_start`, and loading on demand as the main remedies. In a small test from 2018, LastPass added [139 ms](https://www.debugbear.com/blog/measuring-the-performance-impact-of-chrome-extensions). In 2021, Norton's password manager added [about 1 second](https://www.debugbear.com/blog/chrome-extension-performance-2021) on one page. The reports have no such number for 1Password, Bitwarden, or Proton Pass.
- Sourced: DebugBear also found that LastPass and Norton Password Manager [stop the back/forward cache](https://www.debugbear.com/blog/chrome-extensions-website-performance).
- Sourced, vendor: Bitwarden wrote that processing a page change is ["fairly taxing"](https://github.com/bitwarden/clients/pull/10816), and moved the work of its `MutationObserver` to later. The [report](https://github.com/bitwarden/clients/issues/8699) behind it measured 220 to 250 ms in Firefox for an update of a page that took 40 to 50 ms without the extension. In 2023 Bitwarden [took back](https://github.com/bitwarden/clients/pull/5147) its search through shadow trees, because it was slow on pages with many inputs. More fixes followed in [January](https://github.com/bitwarden/clients/pull/17832) and [May 2026](https://github.com/bitwarden/clients/pull/20622).
- Claim by users, not confirmed: Bitwarden makes typing slow in [HackMD](https://github.com/bitwarden/clients/issues/17441), and filling takes 2 to 6 seconds in Firefox since [version 2026.11.0](https://github.com/bitwarden/clients/issues/25885). Both issues are open.
- Sourced, vendor: Proton Pass lists fixes for [content script performance, frame injection, and "injection bottlenecks" on one site](https://github.com/ProtonMail/WebClients/blob/main/applications/pass-extension/CHANGELOG.md).
- Sourced, vendor: 1Password [ran the Prism.js library on pages by mistake](https://www.1password.community/developers-69/1password-chrome-extension-is-incorrectly-manipulating-code-blocks-23713) after a change that was meant to make its package smaller. It broke the colors of code on websites. We found no measurement by others of 1Password's speed, so Guilherme's experience is the evidence that it feels slow.
- Sourced: Chrome stops a worker [after 30 seconds without an event](https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle). A native messaging port [keeps it alive](https://developer.chrome.com/blog/longer-esw-lifetimes). `sendNativeMessage` [starts a new process](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) for each message. Chrome's documentation gives no time for a start.

What the products put into pages:

- Measured, from the packages:

| | 1Password | Bitwarden | Proton Pass |
| --- | --- | --- | --- |
| Scripts in every `https` frame, from the manifest | 39.4 KB at `document_start` | 0.4 KB at `document_start` | 28.8 KB at `document_end` |
| More in the top frame only | None | 2.6 KB | 8.9 KB for passkeys |
| Largest script that is loaded on demand | 141.7 KB | 387.6 KB | 162.3 KB |
| Worker | 814 KB | 1,038 KB | 365 KB |
| Permissions at installation | 15 | 16 | 8 |

  The sizes are after compression. The worker's size is its first file only.
- Measured: on a page with 20 empty frames, 1Password and Proton Pass loaded their large script in all 21 documents, although none has an input. Bitwarden is not in this test, because its background page used all of the CPU in our offline profile. That says something about our setup and nothing about the product.
- Measured: the content scripts of 1Password and Bitwarden contain `MutationObserver` and `requestIdleCallback`, and so does `client.js` of Proton Pass.
- Measured, main-thread CPU time and JavaScript heap for one page load. Medians of 4 rounds, with the range. In each round, every browser loaded the page once.

| Extension | Login form | 20 empty frames | Page that adds 1,500 inputs in 0.5 s | Heap added to the login page |
| --- | --- | --- | --- | --- |
| None | 15.0 ms (14.7 to 17.8) | 255 ms (244 to 255) | 45.5 ms (41.1 to 45.7) | |
| Our detector in every frame | 18.5 ms (14.2 to 20.7) | 300 ms (289 to 317) | 44.7 ms (42.4 to 45.9) | 282 KB |
| Our detector in the top document only | Same program | 259 ms (240 to 266) | Same program | Same program |
| 1Password | 48.6 ms (47.3 to 48.8) | 811 ms (753 to 1,044) | 81.2 ms (80.0 to 89.7) | 1,700 KB |
| Proton Pass | 72.2 ms (71.3 to 74.0) | 748 ms (715 to 754) | 119 ms (116 to 135) | 2,164 KB |

  The column for 20 frames is the sum over all 21 documents and their processes. The load average was between 77 and 613 during these runs. The ranges without an extension stay narrow in spite of that, so CPU time is a usable statistic for the check.
- Measured, against our first design: a detector of 547 bytes in every frame costs about 2 ms for each frame. The size of the script is not the reason. Each frame needs its own isolated world. The specification now puts nothing into frames until the person opens the popup.
- Measured: when the focus enters a frame, the top window gets a `blur` event with the frame as `document.activeElement`. `document.hasFocus()` then finds the right frame. This worked with a first click into the frame, a click after another field, the Tab key, and a cross-origin frame inside another one.

How they connect to the desktop app:

- Sourced: 1Password [sends account information and encryption keys](https://support.1password.com/1password-browser-connection-security/) over the connection, so that the app and the extension share vaults and the lock state. The app checks the browser's code signature on macOS and Windows.
- Sourced: Bitwarden's browser starts [a small proxy](https://contributing.bitwarden.com/getting-started/clients/browser/biometric) that comes with its desktop app, mainly for the unlock with biometrics. Its `nativeMessaging` permission is optional.
- Measured: Proton Pass also asks for `nativeMessaging` only when needed, and its worker names one host. We did not look at what it sends.
- Inferred: all three keep vault data in the extension. This makes them independent of the app, and it is why their workers are large.

Our own programs:

- Measured: the BLOOD host has 354 KB. From its start to its first answer it needed 3.6, 4.1, and 4.7 ms (medians of three sets of 40 starts, p95 11 to 29 ms). The same program in Node needed 39, 43, and 66 ms. Both were driven directly, without Chrome.
- Measured: the round trip from the content script through the worker, the host, and the stand-in app and back took 0.4, 0.7, and 0.2 ms at the median, and 1.2, 4.1, and 0.4 ms at p95 (three sets of 1,000). Messages between content script and worker alone took 0.1 to 0.3 ms.
- Measured: after we stopped the worker, its first reply took 55, 63, and 36 ms at the median, and 123, 100, and 40 ms at p95 (sets of 20, 20, and 15). With a new connection to the host and the app, it was 69, 61, and 39 ms, and 124, 77, and 79 ms. The third set ran when the computer was less busy.
- Measured: from the focus to a painted menu with 5 matches it took 25.7, 14.9, and 24.9 ms at the median, and 55, 28, and 53 ms at p95 (three sets of 60). After a stop of the worker, with the extension's process gone, it was 26 ms at the median and 33 ms at the most (8 runs).
- Measured, against our first plan for the app: with the [vault core](../vault/README.md) in a release build, opening 301 saved items one after another took 3.8 to 5.1 ms (10 runs), with the files in the system's cache. That is 13 to 17 microseconds for each. Reading 5,000 items for each match would take about 70 ms. The specification now keeps the websites in an index while the app is unlocked.
- Not explained: the menu after a stop was faster than the first reply after a stop, although it contains one. In most menu runs, the extension's process was still alive after the worker had stopped, but not in the 8 runs above. The limits use the slower test.
- Measured: `isVisible` of Chrome's `IntersectionObserver` becomes false for an overlay, also a transparent one with `pointer-events: none`, and for opacity and scaling of the menu's element. It stays true for a `clip-path`, where only the ratio drops, and there is no report when the element moves. An element in the top layer stays fully visible when the page fades `html` or `body`. A screenshot confirmed this.
- Measured: a modal dialog blocks clicks on a menu outside it, and not on one inside it. When a person clicks a field or enters it with the Tab key, Chrome sends a trusted `click` or `keyup` after the `focusin`. When a page calls `focus()` and `click()`, the `click` is not trusted.
- Measured, against our first design: an independent review moved a frame with a login form under the pointer from the page around it. The menu inside reported full visibility and an unchanged place. Frames therefore get no menu.
- Measured, against our second design: a script that the worker adds after the `focusin` misses short clicks. The second reviewer saw this when the worker was stopped, and sometimes when it was running. With `click` and `keyup` listeners in the detector itself, the worker got the report in 15 of 15 runs, all with a stopped worker: 5 clicks without a pause between press and release, 5 clicks on the label, and 5 short presses of Tab.
- Measured, by the second reviewer: a page sent one window through 31 pages with a login field in 12.6 seconds, and each one caused a report. A limit that counts such pages would let a web page switch off filling.
- Measured: a frame that never finishes loading blocks the result of `executeScript` with `allFrames`. With `injectImmediately` and a message from each frame, the login frame still reported, with the right `sender.origin`. A sandboxed frame reported the text `"null"`.
- Measured: `trackVisibility` does not occur in the page scripts or menu scripts of the three products.

Security:

- Sourced: Tóth tested 11 password managers. In the default configuration, all could be tricked [into filling data](https://marektoth.com/blog/dom-based-extension-clickjacking/) with hidden menus, and all filled a login on other hosts of the same domain. His page from January 2026 lists Bitwarden (2025.8.2) and Proton Pass (1.31.6) as fixed and 1Password as vulnerable. We did not test this, and it may have changed.
- Sourced: 1Password fills [anywhere on a website by default](https://support.1password.com/autofill-behavior/), and Bitwarden matches the [base domain](https://bitwarden.com/help/uri-match-detection/). Bitwarden [warns](https://bitwarden.com/help/auto-fill-browser/) before it fills into a frame of another origin, or on `http` if the login was saved for `https`.
- Sourced: attackers published a [malicious update](https://techcrunch.com/2024/12/27/cyberhaven-says-it-was-hacked-to-publish-a-malicious-update-to-its-chrome-extension/) of Cyberhaven's extension in December 2024.
- Measured: the Public Suffix List has 356 KB, and 96 KB after compression.

#### Limits

- The other products ran without an account. With one, they may load more or less. We measured one version of each product, on small pages that we wrote and that came over `http`. On `https`, 1Password also loads its passkey scripts.
- The computer was busy, so every elapsed time is too high by an unknown amount, and the ranges are wide. CPU times suffer less, but they are not free of it.
- Our programs do less than the real ones will. They have no handshake, no encryption, no vault, and no origin rules.
- The changes after the second review did not get a third one.
- The visibility tests ran in one version of Chrome, on macOS and headless.

#### Decision

This was a proposal. Guilherme answered EX-1 to EX-19 on 2026-12-31, and [R-012](#r-012-what-do-the-answers-to-ex-1-to-ex-19-need-from-browsers-and-operating-systems) records what follows. None of the three points below changed.

- One small detector follows the focus. It has no `MutationObserver`, does not run in frames, and loads nothing more on pages without a login field.
- The app keeps the vault, the matcher, and the Public Suffix List. The round trip is far below 20 ms, so the extension needs no cache.
- The [budgets](specs/browser-extension.md#performance-budgets) are limits for the merge check. They leave room above our measurements.

The [specification](specs/browser-extension.md#rejected-alternatives) lists the rejected alternatives.

#### Revisit when

The first version of the extension exists and the check can measure it on a quiet computer, Chrome changes the life of workers or the visibility check, or Guilherme changes EX-1, EX-2, or EX-11.

### R-012: What do the answers to EX-1 to EX-19 need from browsers and operating systems?

- Status: Decided
- Date: 2026-12-31
- Author: Claude Opus 5.6, for Guilherme
- Related: [issue #39](https://github.com/seirei-app/seirei-pass/issues/39), [browser extension](specs/browser-extension.md#decisions), [R-011](#r-011-what-makes-a-password-manager-extension-slow-and-which-limits-can-ours-keep), EX-1 to EX-29

#### Question

Guilherme answered EX-1 to EX-19. Some answers differ from the recommendation in the specification. Which facts do the new rules depend on: where each browser looks for the host, how a copy is marked as secret, whether a search through the whole vault fits the limits, and what a store requires for the signing key?

#### Deciding result

- Name a folder for a host manifest as verified only if the maker of the browser documents it or its source code shows it. Mark every other one as unverified.
- Keep the limit of 5 ms for the work in the app if a throwaway search through 5,000 items stays far below it. Otherwise give the search its own limit.
- If a fact makes a decision impossible to carry out, keep the decision and ask Guilherme.

#### Method

- We read the pages and source files below on 2026-12-31.
- We wrote a throwaway search in BLOOD 0.0.28, in a release build, on an Apple M4 Max with macOS 27.0 and a load average of about 7. It looks for a text in 5,000 generated titles and hosts, one after another. Each of the 1,000 texts occurs in none of them, so every run reads everything. We ran the program three times. It is not in the repository.
- We installed no browser and tested no host manifest.

#### Evidence

Browsers:

- Sourced, vendor: [Chrome](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) and [Microsoft](https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging) document the folders of Chrome, Chromium, and Edge on macOS and Linux.
- Sourced, from the code at commit `79b23d8`: Brave [replaces both folders](https://github.com/brave/brave-core/blob/79b23d86a1447271eb5b05150da4c4726c82cac2/app/brave_main_delegate.cc) at its start. On macOS it uses those of Chrome. On Linux it uses the one in [its own data folder](https://github.com/brave/brave-core/blob/79b23d86a1447271eb5b05150da4c4726c82cac2/chromium_src/chrome/common/chrome_paths_linux.cc) for the current user, and Chrome's for all users.
- Sourced, third party: another project [traced the system calls of Brave 159 on Linux](https://github.com/morunai/overtake/pull/43). It read its own folder for the user, and `/etc/chromium/native-messaging-hosts`. Inferred: Brave could not create Chrome's folder there, so the rule of Chromium stayed. That explains why sources on the internet disagree.
- Not verified: the folders of Vivaldi and Arc come from [KeePassXC](https://github.com/keepassxreboot/keepassxc-browser/wiki/Troubleshooting-guide). We found no page of the makers.
- Sourced, vendor: [Arc for macOS and Windows](https://arc.net/) stopped working on 2026-12-22, nine days before EX-15 named it as an example.
- Sourced, vendor: Edge can install extensions [from the Chrome Web Store](https://support.microsoft.com/en-us/edge/add-turn-off-or-remove-extensions-in-microsoft-edge). An extension that is also in the store of Edge needs [both IDs](https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging) in the manifest of the host.
- Sourced, vendor: if another extension already uses a shortcut, Chrome [does not register it](https://developer.chrome.com/docs/extensions/reference/api/commands) for the second one. Edge on Windows uses [`Ctrl+Shift+L` itself](https://support.microsoft.com/en-us/microsoft-edge/keyboard-shortcuts-in-microsoft-edge-50d3edab-30d9-c7e4-21ce-37fe2713cfad), to paste and search. The page does not cover Linux.

Clipboard:

- Sourced: `org.nspasteboard.ConcealedType` is a [convention between makers of Mac programs](https://nspasteboard.org/) and not a rule of the system. The header `NSPasteboard.h` of the macOS SDK says that `NSPasteboardContentsCurrentHostOnly` keeps the contents from other devices.
- Sourced, third party: on Linux, KeePassXC, 1Password, and others use the type [`x-kde-passwordManagerHint`](https://github.com/tosunlab/hisar/pull/564) with the value `secret`. Several clipboard managers respect it.
- Sourced: BLOOD 0.0.28 writes plain text on [macOS](https://github.com/anomalyco/blood/blob/v0.0.28/pkg/ui/mac/shell_mac.m) and [Linux](https://github.com/anomalyco/blood/blob/v0.0.28/pkg/ui/linux/wayland_linux.c), without a mark.
- Sourced: on Wayland, `set_selection` needs the [serial number of an input event](https://wayland.app/protocols/wayland). The protocol [without this rule](https://wayland.app/protocols/ext-data-control-v1) exists in KDE's KWin and not in GNOME's Mutter, according to the list on that page. Inferred: the app may not be able to copy a code on GNOME while the person is in the browser. Nobody tested it.

Search:

- Measured: the throwaway search took 0.11, 0.10, and 0.10 ms at the median, and 0.19, 0.11, and 0.11 ms at p95.
- Inferred from [R-011](#r-011-what-makes-a-password-manager-extension-slow-and-which-limits-can-ours-keep): opening 5,000 items instead would take about 70 ms for each key press.

Signing key:

- Sourced, vendor: with [verified uploads](https://developer.chrome.com/docs/webstore/update), the store accepts only packages with a signature of the publisher's own RSA key. The page says to keep the key out of the Google account. A lost key can be replaced through support, in up to one week. The page does not say what to do about a stolen one.

Against the decisions, from R-011: all 11 password managers in Tóth's test filled a login on other hosts of the same domain, and he counts this as a weakness.

#### Limits

- The folders come from reading. No test shows that a browser starts our host from them. BX-32 is that test.
- We did not look at Dia, Opera, or a browser from Snap or Flatpak, and did not test whether the shortcut of EX-13 works in each browser.
- The search did not handle upper and lower case, accents, or the order of results, and it built no answer.
- The limits for saves and searches are guesses. No use of the product stands behind them.

#### Decision

Guilherme decided EX-1 to EX-19 on 2026-12-31. The [specification](specs/browser-extension.md#decisions) lists them, and marks the ones that differ from the recommendation. For the details that they leave open:

- The app writes the host manifest only for browsers that the person connects, with the folders above.
- The app, not the extension, makes and marks each copy.
- Titles join the index in memory, and the search shares the limit EB-23.
- Arc stays in the text of EX-15. [EX-20](specs/browser-extension.md#decisions) dropped it later.

The numbers for saves and searches, and the other new rules, were proposals with the IDs EX-20 to EX-29. Guilherme answered them later on the same day, see [R-013](#r-013-can-one-submit-listener-notice-a-login) and the [decisions](specs/browser-extension.md#decisions).

#### Revisit when

A browser changes its folders, BX-32 fails in a browser, or the app gets its first clipboard code.

### R-013: Can one submit listener notice a login?

- Status: Decided
- Date: 2026-12-31
- Author: Claude Opus 5.6, for Guilherme
- Related: [issue #41](https://github.com/seirei-app/seirei-pass/issues/41), [submit listener](specs/browser-extension.md#submit-listener), [R-011](#r-011-what-makes-a-password-manager-extension-slow-and-which-limits-can-ours-keep), EX-20 to EX-29

#### Question

EX-26 says that the extension offers to save a login after the person sent a login form. The performance design allows no observer and no timer. Does a single `submit` listener in the detector see the logins, can a page trigger it by itself, does the report survive the navigation, and does it fit the limits?

#### Deciding result

EX-26 was decided before the test, so the test decides the rules and not whether the feature exists.

- Use the listener alone if it sees a click on the button and the Enter key, and if the detector stays below 2,048 bytes.
- If a page can cause a trusted event without the person, require something else in addition.
- If a report gets lost, write down when. Do not add a timer, an observer, or an open port for it.

#### Method

- We wrote a throwaway extension with the detector of the specification and a `submit` listener, a worker that forwards each report to a local server, and five small pages. The programs are not in the repository.
- A script drove Chrome for Testing 153.0.8010.12, headless, with a new profile, over the DevTools protocol. Clicks and keys were input events of the browser. DevTools was not attached to the worker. The pages came over `http` from the same computer.
- To stop the worker, the script closed its target, and checked that it was gone before it sent the form.
- The computer has an Apple M4 Max and macOS 27.0. The load average was about 5.
- The first run had an error: the button was outside the window, so the clicks missed it. We corrected the script and discarded that run.

#### Evidence

- Measured, one run for each case:

| What happens | `submit` event at the document | `isTrusted` | `userActivation.isActive` |
| --- | --- | --- | --- |
| The person clicks the button, or presses Enter in the password field | Yes | True | True |
| The page calls `requestSubmit()` or `button.click()`, and the person did nothing | Yes | **True** | False |
| The page calls `requestSubmit()` after the person clicked somewhere else | Yes | True | True |
| The page sends an event of its own | Yes | False | False |
| The page calls `form.submit()` | No | | |
| The page cancels the event and removes the form, like a single-page app | Yes | True | True |
| The form is in an open shadow tree | No | | |
| The page has no `form` element | No | | |

- Measured: with a running worker, 20 of 20 reports arrived although the page navigated. None arrived twice, and each had the origin of the page that sent it.
- Measured, against a simple design: with a stopped worker, the report depends on the website. In two sets of 12 for each case, 24 of 24 arrived without a navigation, 24 of 24 when the server answered after 300 ms, and 24 of 24 after 1,000 ms. When the server answered at once, **0 of 24** arrived, and 0 of 20 in an earlier set. We did not measure times between 0 and 300 ms.
- Measured: the listener ran for 0.2 ms at the median and 0.6 ms at the most on a login form, and for 0.6 ms and 1.5 ms on a form with 500 inputs (40 runs each, elapsed time with the clock of the page).
- Measured: the throwaway detector has 675 bytes after `gzip -9`, and 508 bytes without the listener.
- Sourced, vendor: Google requires [2-Step Verification](https://developer.chrome.com/docs/webstore/program-policies/two-step-verification) for every account that publishes in the Chrome Web Store. This matters for EX-28.
- Sourced, vendor, read again for EX-20: Arc for macOS and Windows [stopped working on 2026-12-22](https://arc.net/).

#### Limits

- One version of Chrome, headless, on one fast computer. No real website was tested, so we do not know how many logins the listener misses.
- The time inside the listener is not the whole task. The [check](specs/browser-extension.md#runs-and-statistics) must measure the task.
- A worker that Chrome stops by itself may behave differently from one that a script stops.
- No app, no pairing, and no encryption took part.
- Nobody tested whether a window of the app can open without taking the focus, or what happens on GNOME.

#### Decision

Guilherme decided EX-20 to EX-29 and the configurable limits on 2026-12-31. The [specification](specs/browser-extension.md#decisions) lists them. From this test follow these rules:

- One `submit` listener in the detector. It needs a trusted event and a recent action by the person.
- A click anywhere on the page is enough for the second condition, so the limits of EX-25 and the confirmation in the app remain necessary.
- The specification names the logins that the listener misses, and the report that a stopped worker can lose. **Save this login** covers the first kind. Nothing in the browser brings back a lost report.

We rejected an observer, a timer, the permission `webRequest`, and a script in the page's own world. The [specification](specs/browser-extension.md#rejected-alternatives) gives the reasons.

Guilherme answered EX-30 to EX-32 later on the same day, see the [decisions](specs/browser-extension.md#decisions). They do not change the listener. The app, and not the detector, checks whether the person turned offers off for a website.

#### Revisit when

The real extension can be measured, people report that offers are missing on websites that they use, or Chrome changes how it starts workers.

### R-014: Does BLOOD 0.0.29 change what the vault core relies on?

- Status: Decided
- Date: 2026-12-31
- Author: Claude Opus 5.6, for Guilherme
- Related: [issue #46](https://github.com/seirei-app/seirei-pass/issues/46), [R-010](#r-010-what-does-blood-0028-not-do-for-the-vault-core), [signature validation](specs/vault-format.md#signature-validation)

#### Question

[R-010](#r-010-what-does-blood-0028-not-do-for-the-vault-core) asks for another look when the project moves to another BLOOD release. Do the results of the cryptography and the vault format stay the same, and do the seven limits remain?

#### Deciding result

[Issue #46](https://github.com/seirei-app/seirei-pass/issues/46) set the condition: the same observable results on both versions. A vault that one version writes must also open with the other.

#### Method

On Linux x86_64 with btrfs, we ran the checks for [`crypto/`](../scripts/checks/crypto-vectors) and [`vault/`](../scripts/checks/vault) at commit `3f60821` with BLOOD 0.0.28, and on the upgrade branch with 0.0.29.

A throwaway program, built with each version, did two more things. It opened the account that the release build of [`vault/smoke`](../vault/smoke/main.blood) leaves on the disk, in all four combinations of writer and reader. It also ran [`ed25519-verify.json`](specs/test-vectors/ed25519-verify.json) through `crypto.Unaudited` and `crypto.awslc`. The program is not in the repository.

For the limits, we compared the source at tags `v0.0.28` and `v0.0.29`, and compiled small changes to the vault core and the crypto binding with both.

#### Evidence

- Measured: both versions pass the same 13 crypto tests and 69 vault tests, with the same number of cases.
- Measured: each version opens the account that the other wrote, finds no damage, and reads the item back. Opening changes no file.
- Sourced: `crypto.awslc` pins the same AWS-LC archives in both versions.
- Measured: 52 vectors have a 32-byte key and a 64-byte signature. In 0.0.28, `crypto.awslc` accepts 12 that the rule rejects. In 0.0.29, it accepts 1, `ed-06-1`, where `R` is the identity. `crypto.Unaudited` accepts only that one in both versions.
- Measured: `std.crypto.ed25519_public_key_valid`, which is new, gives the expected result for all 75 vectors with a 32-byte key.
- Measured: `crypto.awslc` needs the `.Random` capability. Without it in the two `Dep` entries, `blood check` fails.
- Sourced: the four limits of R-010 about files are the same in the source.
- Measured: the other three limits of R-010 remain. Two more limits that comments in the code name also remain: a `for` loop needs a type with `clone`, and passing a `linear` value to C does not count as using it.

#### Limits

Nothing ran on macOS or Linux arm64 with 0.0.29. We read only the parts of the BLOOD changes that this project uses.

#### Decision

Use BLOOD 0.0.29. The vault format does not change. The app still runs its own [Ed25519 checks](specs/sync-protocol.md#how-to-implement-the-rule-on-each-platform), because both providers accept `R` as the identity.

#### Revisit when

The project moves to another BLOOD release.

### R-015: Does the website index answer within 5 ms?

- Status: Decided
- Date: 2027-01-01
- Author: Claude Opus 5.6, for Guilherme
- Related: [issue #51](https://github.com/seirei-app/seirei-pass/issues/51), [index of websites](specs/browser-extension.md#index-of-websites), [EB-23](specs/browser-extension.md#performance-budgets), [R-011](#r-011-what-makes-a-password-manager-extension-slow-and-which-limits-can-ours-keep), [R-012](#r-012-what-do-the-answers-to-ex-1-to-ex-19-need-from-browsers-and-operating-systems)

#### Question

Can an index that is a plain list of wiped entries, and that each query reads from the start to the end, keep the 5 ms of EB-23 with 5,000 logins? A lookup table by site would be faster, but it would hold more copies of private text.

#### Deciding result

If p95 is at most 5 ms for each kind of query, keep the list. If one kind is slower, look for a faster structure that is wiped in the same way, or report the number.

#### Method

- [`index_measurement_tests.blood`](../vault/index_measurement_tests.blood) makes an account with 8 vaults and 5,000 generated logins on the real disk, saves it, and locks it. It then opens the account and builds the index 5 times. Each login has a title and two websites. One website has a site of its own, and all logins share the site of the other one.
- The format cannot store a website yet, so the test reads each one from a labelled text field of the item. The rest is the code of the app.
- Each kind of query ran 1,000 times after each build. The pages were all different. The time includes the wipe of the result. The test checks the number of results of every query.
- The command was `SEIREI_INDEX_LOGINS=5000 blood test --release vault -k "the index answers" --show-output`, with BLOOD 0.0.29.
- The computer was `arch-vm`: Arch Linux, x86_64, a virtual machine with 8 threads of an AMD EPYC 9354P. Its load average was 1.1 at the start. An earlier series with a load average of 4.3 gave at most 0.28 ms at p95, and its slowest query took 3.2 ms.

#### Evidence

Measured. Each cell has the lowest and the highest value of the 5 rounds.

| Query | p50 | p95 | Slowest of all |
| --- | --- | --- | --- |
| `match`, one login | 0.10 to 0.14 ms | 0.13 to 0.15 ms | 0.7 ms |
| `match`, no login | 0.11 to 0.14 ms | 0.13 to 0.17 ms | 0.3 ms |
| `match`, all logins | 0.17 to 0.23 ms | 0.22 to 0.25 ms | 0.3 ms |
| `search`, no item | 0.17 to 0.20 ms | 0.22 to 0.26 ms | 0.4 ms |
| `search`, one item | 0.15 to 0.18 ms | 0.22 to 0.25 ms | 2.0 ms |
| `search`, all items | 0.09 to 0.10 ms | 0.15 to 0.16 ms | 0.8 ms |

- **Measured: the build.** All 5,000 items took 124 to 147 ms, in steps of 64 items. A step took 1.5 to 2.0 ms at p50 and 2.3 to 2.6 ms at p95. The slowest one took 2.9 ms. The app can use the account between two steps.
- **Inferred: the limit is the walk through all entries.** A query that finds nothing costs about as much as one that finds one login, and it copies no text.

#### Limits

- **This is not the measurement of EB-23.** Its reference computer is Guilherme's MacBook, and it also needs the field for websites (XV-1).
- It does not include opening the matching items for their usernames, the encryption, or the browser.
- Real titles can be longer. Nobody measured titles of 1,024 bytes, or many websites for each login.
- The build finds each item with a walk through the list of items, as `with_item` always did. Its time therefore grows faster than the number of items. Nobody measured it near the limit of 100,000 items.

#### Decision

Keep the plain list. Each entry is in its own `Secret`, and no second table holds a copy of a host or a site. The only changed copy is the folded title. We rejected a table by site, because the list needs a small part of the limit.

#### Revisit when

XV-1 exists, EB-23 is measured on the reference computer, or accounts have many more than 5,000 logins.

### R-016: Do stored websites keep the index within 5 ms?

- Status: Decided
- Date: 2027-01-01
- Author: Claude Opus 5.6, for Guilherme
- Related: [issue #53](https://github.com/seirei-app/seirei-pass/issues/53), [XV-1](specs/browser-extension.md#vault-format), [R-015](#r-015-does-the-website-index-answer-within-5-ms)

#### Question

R-015 measured the index before the format could store a website, and asked for a new measurement when it can. Each website is now a field that the app decodes and checks. Does the plain list still keep the 5 ms of EB-23?

#### Deciding result

If p95 is at most 5 ms for each kind of query, keep the list. If one kind is slower, look for a faster structure that is wiped in the same way.

#### Method

The same test, account size, and command as in R-015, on the same computer, `arch-vm`, with BLOOD 0.0.29. The websites are now real fields of kind 3, and the build is the public `build_index`. The test ran once on the branch and then once on commit `9ceae2f` of `main`, each with 5 rounds. Other work ran on the computer: the load average was 6 to 8, with 8 threads.

#### Evidence

Measured on the branch. Each cell has the lowest and the highest value of the 5 rounds.

| Query | p50 | p95 | Slowest of all |
| --- | --- | --- | --- |
| `match`, one login | 0.11 to 0.12 ms | 0.14 to 0.15 ms | 0.5 ms |
| `match`, no login | 0.10 to 0.12 ms | 0.13 to 0.15 ms | 0.2 ms |
| `match`, all logins | 0.17 to 0.23 ms | 0.23 to 0.25 ms | 0.4 ms |
| `search`, no item | 0.16 to 0.24 ms | 0.22 to 0.29 ms | 0.4 ms |
| `search`, one item | 0.15 to 0.17 ms | 0.20 to 0.25 ms | 0.3 ms |
| `search`, all items | 0.08 to 0.10 ms | 0.14 to 0.15 ms | 0.9 ms |

- **Measured: the build.** All 5,000 items took 115 to 147 ms on the branch, and 124 to 199 ms on `main`. The slowest step of 64 items on the branch took 3.1 ms.
- **Measured: `main` has the same order of times.** Its p95 was at most 0.31 ms. The two runs did not alternate, so this is no comparison of their speed.

#### Limits

The limits of R-015 still apply. This is not the measurement of EB-23 on its reference computer.

#### Decision

Keep the plain list.

#### Revisit when

EB-23 is measured on the reference computer, or accounts have many more than 5,000 logins.

### R-017: Does BLOOD 0.0.30 change the cryptography, the vault format, or the wiping?

- Status: Decided
- Date: 2027-01-01
- Author: Claude Opus 5.6, for Guilherme
- Related: [issue #55](https://github.com/seirei-app/seirei-pass/issues/55), [R-010](#r-010-what-does-blood-0028-not-do-for-the-vault-core), [R-014](#r-014-does-blood-0029-change-what-the-vault-core-relies-on), [signature validation](specs/vault-format.md#signature-validation), [secrets in memory](specs/vault-format.md#secrets-in-memory)

#### Question

[R-014](#r-014-does-blood-0029-change-what-the-vault-core-relies-on) asks for another look with each BLOOD release. Does 0.0.30 change a result of the cryptography, the files of a vault, or what a wipe leaves in memory? Can the app drop one of its own Ed25519 checks?

#### Deciding result

Use 0.0.30 if the results are the same, or if we can explain each difference and it weakens nothing. Drop an Ed25519 check only if both BLOOD providers reject every vector that the check rejects.

#### Method

Everything ran on `arch-vm`, on Linux x86_64 with btrfs.

- We compared the source at tags `v0.0.29` and `v0.0.30`.
- We built [`vault/smoke`](../vault/smoke/main.blood) from commit `64a8938` of `main` with each version, and compared the programs. We repeated both builds with empty caches, because the two versions use the same cache format.
- Each version refuses the `package.lock` of the other one. To build one revision with both, use a temporary copy of it for each compiler, and put the lockfile of that compiler's version into the copy.
- We ran the checks for [`crypto/`](../scripts/checks/crypto-vectors) and [`vault/`](../scripts/checks/vault) with each version.
- The throwaway program of R-014, built with each version, ran [`ed25519-verify.json`](specs/test-vectors/ed25519-verify.json) through `crypto.Unaudited` and `crypto.awslc`. It also opened an account that `vault/smoke` wrote, and copies of it with one changed bit in each file, in all four combinations of writer and reader.
- We compiled small changes to the vault core and the crypto binding with both versions, to see which limits of R-010 and R-014 remain.

#### Evidence

- **Sourced: the libraries are the same.** The directories `std`, `pkg/crypto`, `pkg/regex`, and `pkg/verify` have the same Git tree in both tags. They contain the Ed25519 code, `Secret`, the wipe functions, the memory allocator, and the pinned AWS-LC archives. In `package.lock`, the content hash of each package did not change.
- **Measured: the release programs are the same.** Both versions build a `vault/smoke` with the SHA-256 `6fe158b00d9442b2f09d226b323e66ea75caf7d8981dcaeffa3c55e3f966aca9`, also with empty caches. Each wipe in that program is therefore the same machine code.
- **Measured: Ed25519 did not change.** 52 vectors have a 32-byte key and a 64-byte signature. Each provider gives the same verdict for all of them in both versions. Each still accepts one that the rule rejects, `ed-06-1`, where `R` is the identity.
- **Measured: the vault files did not change.** Each version opens and changes the account that the other wrote. For the damaged copies, all four combinations give the same results.
- **Measured: the memory search finds the same.** In both versions, no planted title or website is left after a lock.
- **Sourced: the ownership check is stricter.** 0.0.29 accepted code that replaced a borrowed local while a borrow into it was still in use. 0.0.30 rejects that code. Measured: it accepts all code of this project without a change, so the project had no such case that the new check finds.
- **Sourced: the other fixes do not reach this project.** It does not use `pkg/grammar`, `pkg/grpc`, `pkg/tar`, or `pkg/walk`. The fix for constants concerns incremental development builds.
- **Measured: the limits remain.** The three limits of R-010 about the language, and the two that R-014 added, are the same. The four about files are in `std`, which did not change.
- **Measured: 0.0.30 no longer selects 0.0.29 from a pin.** `blood check` fails in a checkout that pins 0.0.29. With `BLOOD_TOOLCHAIN=0.0.29` it works, and `scripts/check` of that checkout still accepts only 0.0.29.

While we checked the wipes, we found that the memory test could miss two of them. We removed the wipe of the folded search text, and then the wipe of the page's origin. The old test passed both times. The allocator writes over the start of a freed block, where the text was, and the next query reuses the block. The test now puts other text before each mark, and searches the memory after each query. It fails for each removed wipe.

#### Limits

- Nothing ran on macOS or Linux arm64 with 0.0.30. On both, BLOOD now needs a newer Clang, and on macOS it links in another way.
- The comparison of the programs covers the code that `vault/smoke` uses, on x86_64. The tests are debug builds.
- The memory search cannot see registers, and it does not search the release build.

#### Decision

Use BLOOD 0.0.30. The vault format does not change. The app keeps all of its [Ed25519 checks](specs/sync-protocol.md#how-to-implement-the-rule-on-each-platform). Both providers still accept `R` as the identity, and no result supports a change to the other checks. We found no security regression.

#### Revisit when

The project moves to another BLOOD release, or runs on macOS or Linux arm64 with 0.0.30.

### R-018: Can a pairing that was reported as failed or removed sign again?

- Status: Decided
- Date: 2027-01-01
- Author: Claude Opus 5.6, for Guilherme
- Related: [issue #57](https://github.com/seirei-app/seirei-pass/issues/57), [pull request #58](https://github.com/seirei-app/seirei-pass/pull/58), [blocked pairings](specs/vault-format.md#blocked-pairings), [R-008](#r-008-does-a-power-loss-during-a-save-lose-data)

#### Question

A save can end without a clear result, and the disk can then refuse every later write. Can a pairing that the app reported as failed or removed come back with the next open?

#### Deciding result

If one sequence of failures brings it back, the format needs a record that is on the disk before the report. If the record itself can fail, the app must not report a success.

#### Method

We ran the vault core on the simulated disk of BLOOD, `std.sim.SimFs`, on `arch-vm`. [`pairing_recovery_tests.blood`](../vault/pairing_recovery_tests.blood) fails each call in turn while a pairing is added or removed, locks the account on the broken disk, and opens it on a working one. [`pairing_model_tests.blood`](../vault/pairing_model_tests.blood) runs random sessions of edits, saves, locks, failing calls, and power losses, and compares each open with what the account reported. [`pairing_matrix_tests.blood`](../vault/pairing_matrix_tests.blood) runs every sequence of up to three edits on a disk that breaks in one of 11 ways, with another open on the broken disk, a flush that works again or not, and a power loss or none.

#### Evidence

- **Measured: yes, without a record.** At commit `969a7ac`, a pairing signed again after two saves that ended as `Unconfirmed`, and after one that ended as `Lost`. An independent review found this.
- **Measured: also with a record that nobody flushed.** At commit `bbf607e`, an open found a block file that was not on stable storage yet, and the app relied on it. After 8 of 16 simulated power losses, the pairing signed again. The random sessions found the same failure. A second review found it first.
- **Measured: not since commit `81b882d`.** Every test passes there, with the 3,200 random sessions that the tests had then, and 12,000 others in a private run.
- **Measured: three other parts of the code disagreed about the same pairing.** At commit `4da7ff3`, a blocked pairing still signed in the session that added it, a removal that the disk refused was listed as removed, and one block file that stayed stopped the cleanup and later edits. A third review found this. One table now decides all of it, and the random sessions compare the list with the next open. A fourth review then found that a block file that the disk does not accept also stopped later edits. The tests now have 1,500 more sessions on a disk that refuses single block files.
- **Inferred: some results stay unknown.** The state of the disk is the same if the last step worked and if it worked but reported an error. If the disk then refuses everything, no program can record which one it was. The same is true if the deletion of a block file works and its flush fails.
- **Measured: the design shared a wrong premise.** Four rounds of fixes assumed that the open account can remember what the disk may still do, and correct itself later. At commit `70f12c6`, a manifest left out a pairing whose removal was in doubt. After a lock, nothing remembered the doubt, and after a power loss the pairing signed again. An open also read first and flushed later, and it then repaired its view with a deletion that a read-only account must not try. A fifth review found both. The matrix found them too, and it found the second one in a writable account.
- **Measured: two rules on the disk replace that memory.** A manifest leaves out a pairing only after its block file is durable, and an open flushes before it reads. They need seven stages in place of eight, and no repair after an open. The matrix, the random sessions, and every older test pass.

#### Limits

- No real disk failed in these tests, and no real power loss happened.
- A disk that reports a flush as done and loses it breaks every rule here.
- Someone who can write to the account directory can delete a block file, or put back an old copy.

#### Decision

Each new pairing starts blocked on the disk, and a removal blocks the pairing before the app reports it. Only a pairing whose save has finished signs, and a result that the disk did not confirm has a state of its own. A manifest never hides a doubt, and an open flushes before it reads. We rejected three alternatives. To refuse an open that cannot flush would be simpler still, but a person with a failing disk could then not read a single password. A second commit that activates a pairing has the same problem in its own last step. A secret that only the extension holds would solve it for a new pairing, but not for a removal, and it would change the pairing protocol.

#### Revisit when

The app runs on a system without a directory flush, or another object gets a right that a person can take back.

## Template

```markdown
### R-NNN: Question in one line

- Status: Open
- Date: YYYY-MM-DD
- Author:
- Related: links to issues, pull requests, or open question IDs

#### Question

What do we need to know, and which decision depends on it?

#### Deciding result

Which result would lead to which decision? Write this before you collect evidence.

#### Method

What did you run or read? Include versions, hardware, inputs, commands, and links.

#### Evidence

What did you observe? Label each claim as measured, sourced, or inferred.

#### Limits

What does the evidence not show? What could make it wrong?

#### Decision

What did we choose, and which alternatives did we reject? Who decided?

#### Revisit when

What change would make us ask this question again?
```
