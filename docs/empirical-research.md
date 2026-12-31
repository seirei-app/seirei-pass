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
| [R-003](#r-003-does-a-comparison-with-one-device-make-it-safe-to-dismiss-a-fork-warning) | 2026-12-30 | Does a comparison with one device make it safe to dismiss a fork warning? | Decided | Yes for a fork with that device. No for a fork with a third device, which is open as SY-15. |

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

- Status: Decided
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
