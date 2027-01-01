# Command-line client

- Version: 1
- Status: Draft. Nothing implements this page yet.

This page specifies `seirei`, the command that gives secrets from a Seirei Pass vault to agents, scripts, and people in a terminal. [Agent access](agent-access.md) defines tokens, scopes, bundles, and use records. The key words "MUST", "SHOULD", and "MAY" have the meaning that [that page](agent-access.md#conventions) gives them.

`seirei` has one way in: an [agent token](agent-access.md#token). In version 1, it opens only [bundles](agent-access.md#bundles):

- It MUST NOT ask for the master password or the Secret Key.
- It MUST NOT unlock the vault or open the account directory.
- It MUST NOT talk to the running app.

A person who wants to use it in their own terminal creates an agent for it in the app.

On 2026-12-31, Guilherme accepted the defaults of version 1 in [issue #30](https://github.com/seirei-app/seirei-pass/issues/30). The [decisions](agent-access.md#decisions) that shape this page are AG-2 to AG-5, AG-7, and AG-15.

- [Commands](#commands)
- [Secret references](#secret-references)
- [Token](#token)
- [Read a secret](#read-a-secret)
- [Run a command](#run-a-command)
- [Fill in a template](#fill-in-a-template)
- [Output](#output)
- [Exit codes](#exit-codes)
- [Process rules](#process-rules)
- [What BLOOD provides](#what-blood-provides)

## Commands

| Command | What it does | Prints a secret |
| --- | --- | --- |
| `seirei read <reference>` | Prints one field | Yes |
| `seirei run [--env NAME=<reference>]... [--env-file <path>]... -- <command> [args]` | Starts a command with secrets in its environment | No |
| `seirei inject [--in <path>]` | Fills in a template and prints the result | Yes |
| `seirei list [--vault <vault>]` | Lists the items in scope: IDs, titles, and the label and kind of each field | No |
| `seirei status` | Shows the agent, its scope, its expiry, the age of each bundle, and the number of waiting use records | No |
| `seirei sync` | Sends waiting use records, and then fetches new bundles | No |
| `seirei token save` | Reads a token from standard input and stores it in the operating system's credential store | No |
| `seirei token forget` | Removes the stored token, the cached bundles, and the sent use records | No |

These flags work with every command:

| Flag | Meaning |
| --- | --- |
| `--json` | Machine-readable [output](#output) |
| `--token-file <path>` | Reads the token from this file. `-` is standard input. |
| `--offline` | Makes no network request |
| `--help`, `--version` | Need no token |

`list` and `status` release no secret, so they write no use record. Titles are still private data, and a person should treat the output of `list` with care.

`seirei` MUST NOT have a command that changes the vault, or that creates, changes, or revokes an agent. Only the app on an enrolled device [manages agents](agent-access.md#create-change-and-revoke-an-agent).

## Secret references

A reference names a field. It is not a secret, so it can be in a repository, a command line, or a configuration file.

```text
seirei://<vault>/<item>/<field>
```

- Each part is a name or an ID. An ID is `id:` and 32 lowercase hexadecimal digits. A field has no ID, so its part is always a label.
- Characters outside `A-Z a-z 0-9 - . _ ~` are percent-encoded as UTF-8. The client compares names byte for byte.
- If a name matches more than one vault, item, or field, the client MUST fail with `ambiguous`. It MUST NOT choose one.
- If a part matches nothing, the client fails with `not_found`. An item outside the scope gives the same error, because the client cannot know that it exists.

A title can say which services a person uses. For a public repository, use IDs.

## Token

The client takes the token from the first of these places that is set:

1. `--token-file`
2. The file that `SEIREI_TOKEN_FILE` names
3. `SEIREI_TOKEN`
4. The operating system's credential store

- There is no flag that takes the token itself, because other users can read command lines on many systems.
- The client MUST NOT write the token to a file. A token is a plaintext secret. The only place where the client stores one is the operating system's credential store. Otherwise the person's job system keeps it and provides it for each run.
- `seirei token save` MUST fail with `unsupported` if the system has no credential store that the client can use. It MUST NOT fall back to a file. BLOOD 0.0.30 supports only the macOS Keychain, so on Linux the person provides the token for each run in one of the first three ways.
- If a token file can be read by other users, the client MUST refuse it.
- `SEIREI_TOKEN` is the weakest of the four. Every process of the same user can often read it, also in the environment of `seirei` itself while it waits for a command. A job system that can mount a secret as a file should use `SEIREI_TOKEN_FILE`.

## Read a secret

```sh
seirei read "seirei://Work/Database/password" | psql-login --password-stdin
```

- The client writes exactly the bytes of the field. It adds a newline only if standard output is a terminal.
- If the agent is [run only](agent-access.md#agent-details), the client MUST refuse, with `not_permitted`. This is the default, so `read` works only for an agent for which the person allowed any output.

Prefer a pipe into the program that needs the secret, or `seirei run`. An AI agent that runs `seirei read` alone puts the secret into its own context, and often into a transcript that is stored elsewhere.

## Run a command

```sh
seirei run --env PGPASSWORD=seirei://Work/Database/password -- psql -h db.example -U app
```

1. The client reads all references and stops at the first error. It starts nothing if one is missing.
2. It writes the [use record](agent-access.md#write-a-record).
3. It starts the command directly, without a shell, with the secrets in its environment.
4. It returns the command's exit code.

These rules cover the environment:

- The child gets the client's own environment, the secrets, and nothing else. A secret replaces a variable with the same name.
- The client MUST remove `SEIREI_TOKEN` and `SEIREI_TOKEN_FILE` from the child's environment. A child that prints or uploads its environment then does not leak the token. This does not stop a hostile child of the same user, which can read the token wherever `seirei` got it.
- The client resolves only what `--env` and `--env-file` name. It MUST NOT look for references in the environment that it inherits, because another program could have put them there.
- An env file has one `NAME=<reference>` on each line. Empty lines and lines that start with `#` are ignored. A value that is not a reference is an error, so that nobody keeps a plaintext secret there.
- If two entries name the same variable, the client MUST fail.
- A value with a zero byte cannot be in an environment. The client MUST fail with `invalid_value`.

### What an environment variable exposes

An environment variable is convenient and not private:

- On Linux, `/proc/<pid>/environ` holds [the environment that the program started with](https://man7.org/linux/man-pages/man5/proc_pid_environ.5.html). A process that may trace the child can read it, which usually includes every process of the same user. The child cannot remove a value from it by unsetting the variable.
- Every process that the child starts [inherits](https://systemd.io/CREDENTIALS/) the variable.
- Crash reporters and debug pages often print the environment.

The secrets are not in the environment of `seirei` itself. If a program can read a secret from standard input or a file descriptor, use `seirei read` with a pipe instead. The documentation MUST say so.

### Masking

By default, the client reads the child's standard output and standard error, and replaces each secret value with `[hidden by seirei]`.

- It compares exact bytes, also across two reads. It does not mask a value shorter than 4 bytes, and says so on standard error.
- It does not find a value that the child encodes, splits, or changes. Masking catches accidents, and it is not a security boundary.
- The child's output is then a pipe and not a terminal. `--no-masking` gives the child the real streams, for interactive programs. A run-only agent MUST NOT use it.
- The client forwards `SIGINT`, `SIGTERM`, and `SIGHUP` to the child.

With `--no-masking`, the client SHOULD replace itself with the command instead of waiting for it. No process then holds the token or the bundle while the command runs.

## Fill in a template

```sh
seirei inject --in config.template.yaml | kubectl apply -f -
```

The client replaces each `{{ seirei://Work/Database/password }}` with the value, and prints the result to standard output. Without `--in`, it reads the template from standard input.

- There is no flag for an output file.
- The client fills in every reference or prints nothing.
- It inserts the exact bytes, without quotes or escapes. A value can therefore break the syntax of YAML, JSON, or a shell script. The documentation MUST warn about shell scripts.
- It does not look for references inside a value that it inserted.
- A run-only agent MUST NOT use this command.

## Output

- **Standard output** holds only the result that the person asked for.
- **Standard error** holds errors, warnings, and progress. It MUST NOT hold a secret, a token, or a part of one.
- **The client never writes a plaintext secret to disk.** It MUST NOT put one in a temporary file, a cache, a log, or a crash report. The cached bundle and the waiting use records stay sealed.
- `read` and `inject` MUST check what standard output is. If it is a regular file, the client MUST refuse, with `refused_output`, before it reads the references, so this refusal leaves no use record. This stops `seirei read ... > secret.txt`. It does not stop `| tee secret.txt`, because the client cannot see behind a pipe.
- The client MUST NOT have a flag, a variable, or a setting that overrides this refusal. A tool that needs a file needs a pipe, or a memory file system that the person fills from a pipe.

With `--json`, each command prints one JSON object on standard output and has `"schema": 1`:

```json
{ "schema": 1, "vault": "Work", "item": "Database", "field": "password", "value": "...", "in_conflict": false }
```

- A new field can appear at any time. A field never changes its meaning under the same `schema`.
- `list` and `status` never have a `value`.
- `run --json` changes only the client's own errors. The child's output stays as it is.

An error with `--json` is one object on standard error:

```json
{ "schema": 1, "error": { "code": "not_found", "message": "No field matches this reference." } }
```

A program MUST decide by `code`, not by `message`. A message MUST NOT contain text from the vault, because an agent may read it as an instruction. The same holds for titles in `list`: a person who saves an item can write anything there, so an agent should treat titles as data.

The client warns on standard error if a value is [in conflict](agent-access.md#bundle-content), or if the bundle comes from the cache because the server did not answer.

## Exit codes

| Exit code | `code` | Meaning |
| ---: | --- | --- |
| 0 | | Success |
| 1 | `internal_error` | A bug or an unexpected system error |
| 2 | `usage`, `ambiguous`, `invalid_value` | Wrong arguments, a name that matches twice, or a value that does not fit in an environment |
| 3 | `not_found` | The reference matches nothing in scope |
| 4 | `token_missing`, `token_invalid`, `unsupported` | No usable token or credential store |
| 5 | `agent_revoked`, `agent_expired` | The agent may not read any more |
| 6 | `unavailable`, `too_old` | No bundle and no server, or the cached bundle is past its offline limit |
| 7 | `verification_failed` | A signature, a chain, or a bundle is wrong or older than before |
| 8 | `refused_output`, `not_permitted` | Standard output is a file, or the agent is run only |
| 9 | `rate_limited` | A limit was reached |
| 10 | `record_failed` | The use record could not be stored, so no secret was released |

`seirei run` returns the exit code of the command, or 128 plus the signal number if a signal ended it. If the command never started, the exit code is 125 for every error in the table above, 126 if the command cannot run, and 127 if it does not exist. The `code` on standard error with `--json` names the exact error. With other codes, a caller could not tell an error of `seirei` from one of the command.

An agent SHOULD stop and tell a person after 4, 5, 7, and 10. It MAY try again after 6 and 9.

## Process rules

- **No secret in an argument.** The client MUST NOT accept a secret or a token as an argument, and MUST NOT put one in an argument of a program that it starts.
- **One state directory.** The client keeps its verified chain, its sealed bundle, and its waiting records in one directory with mode `0700`, or in the directory that `SEIREI_STATE_DIR` names. None of the files holds a plaintext secret. Someone who can change them can make the client forget its newest bundle.
- **Secrets in memory.** The client follows the [memory rules](vault-format.md#secrets-in-memory) of the vault format. It opens the bundle as late as possible, copies only the fields that it needs, and wipes the scope key and the other items at once. It wipes the token's seed after it derives the keys, and each secret after it has written it or started the command. With masking, it must keep the values until the command ends.
- **No claim about erasure.** The documentation MUST NOT say that no copy remains. The child's environment holds a copy that the client cannot wipe.
- **No core dumps.** The client SHOULD turn off core dumps for itself before it reads the token.
- **No update check, no telemetry.** The client talks only to the `server_origin` in the token.
- **No plug-ins and no configuration file in the working directory.** A repository that an agent opens could otherwise change what the client does.

## What BLOOD provides

The client is part of the product, so it is written in BLOOD like the app. We read the source of 0.0.29 on 2026-12-31 and ran none of it. Every file that this section links is the same at tag [`v0.0.30`](https://github.com/anomalyco/blood/tree/v0.0.30).

| Need | What exists |
| --- | --- |
| Parse commands and flags | The [`cli`](https://github.com/anomalyco/blood/blob/v0.0.30/std/cli/lib.blood) library derives a parser from a type. |
| Set the child's exact environment | [`std.sys.Command`](https://github.com/anomalyco/blood/blob/v0.0.30/std/sys.blood#L304) has an `env` field that replaces all of it. |
| Replace the client with the command | [`std.sys.exec_replace`](https://github.com/anomalyco/blood/blob/v0.0.30/std/sys/process.blood#L1135). It does not search `PATH`. |
| Tell a regular file from a pipe or a terminal | [`std.sys.Fs`](https://github.com/anomalyco/blood/blob/v0.0.30/std/sys/fs.blood#L155) returns the kind of an open file descriptor. |
| Credential store | [`ui.desktop.CredentialHost`](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/ui/desktop/cred.blood), only for the macOS Keychain. It takes up to 65,536 bytes. |
| Wipe an environment before the command starts | Not found. The environment of a child is a list of `str`, which cannot be the content of a `Secret`. The client would have to wipe it with `std.text.zeroize`. |
| Turn off core dumps, or lock memory | Not found. No code in `std` or `pkg` sets `RLIMIT_CORE` or calls `mlock`. The client would need its own binding. |

Whether the wipe works on the lists that `std.sys` copies is a question for the first implementation.
