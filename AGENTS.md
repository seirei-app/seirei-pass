# Agent guide

Seirei Pass is a desktop password manager that will be written entirely in BLOOD. Read these documents before you change anything:

- [Design principles](docs/design-principles.md): how to make engineering decisions here.
- [Project goals](docs/project-goals.md): what is decided, and the open questions for Guilherme.
- [Empirical research](docs/empirical-research.md): the log of decisions that depend on evidence, and its template.

Follow these rules in every change:

- Do not guess about BLOOD. If a document does not answer your question about its syntax, tools, or libraries, add the question to [the open questions](docs/project-goals.md#open-questions-for-guilherme).
- Never commit secrets, credentials, personal data, or real vault data. This repository is public.
- Do not invent research results, quotes, or past decisions.
- Write everything in the repository in English.
