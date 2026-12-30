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

There are no entries yet.

| ID | Date | Question | Status | Decision |
| --- | --- | --- | --- | --- |

## Entries

There are no entries yet.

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
