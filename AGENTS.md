# Agent guide

Seirei Pass is a local-first desktop password manager. The desktop app is written entirely in [BLOOD](https://github.com/anomalyco/blood). The optional zero-knowledge sync server is written in TypeScript, and it never sees plaintext or keys. The app and the server share a written protocol specification and byte-level test vectors, not code.

Read these documents before you change anything:

- [Design principles](docs/design-principles.md): how to make engineering decisions here.
- [Project goals](docs/project-goals.md): what is decided, and the open questions for Guilherme.
- [Empirical research](docs/empirical-research.md): the log of decisions that depend on evidence, and its template.
- [Threat model](docs/threat-model.md): what the app protects, who it protects against, and where protection stops.

Follow these rules in every change:

- Do not guess about BLOOD. If a document does not answer your question about its syntax, tools, or libraries, add the question to [the open questions](docs/project-goals.md#open-questions-for-guilherme).
- Never commit secrets, credentials, personal data, or real vault data. This repository is public.
- Do not invent research results, quotes, or past decisions.
- Show in every code pull request that the change works, in the Verification section of the template. See [the rules for the proof](docs/design-principles.md#prove-that-a-change-works).
- Before you merge a pull request, run `scripts/check --pr <number>` and make sure that it passes. State in the pull request which checks passed and on which machine. See [where merge checks run](docs/design-principles.md#where-merge-checks-run).
- Write everything in the repository in English.
