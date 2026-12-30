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
