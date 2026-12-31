# Sync server

This is the start of the optional zero-knowledge sync server. It stores signed, encrypted operations in order and returns them. It never holds plaintext or a key that opens a vault.

The [sync protocol](../docs/specs/sync-protocol.md) is the source of truth. The server is not ready for real vaults: no client exists, and the parts under [Not implemented](#not-implemented) are missing.

## Run it

The server needs Node 26.8.1 or a later 26 release. It has no runtime dependencies and no build step.

```sh
cd server
SEIREI_SYNC_ORIGIN=http://127.0.0.1:8787 \
SEIREI_SYNC_ADMISSION_TOKEN="$(openssl rand -hex 32)" \
npm start
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `SEIREI_SYNC_ORIGIN` | Required | Scheme, host, and port that clients use. Devices sign this value. |
| `SEIREI_SYNC_ADMISSION_TOKEN` | | Decides who may create a vault. At least 128 random bits, in hexadecimal or base64. |
| `SEIREI_SYNC_OPEN_ADMISSION` | | `true` lets anyone create a vault. Set either this or the token. |
| `SEIREI_SYNC_HOST` | `127.0.0.1` | Address to listen on |
| `SEIREI_SYNC_PORT` | `8787` | Port to listen on. 0 picks a free one. |
| `SEIREI_SYNC_DATABASE` | `seirei-sync.sqlite` | Path of the SQLite file. Do not use a network file system. |
| `SEIREI_SYNC_CHALLENGE_TTL` | `60` | Lifetime of a challenge in seconds, at most 60 |
| `SEIREI_SYNC_SESSION_TTL` | `900` | Lifetime of a session in seconds, at most 900 |
| `SEIREI_SYNC_AUTH_RATE_LIMIT` | `60` | Challenge and session requests per minute for each client address |

The server speaks plain HTTP, so put a proxy with TLS in front of it. The rate limit lives in the memory of one process and uses the address of the connection. Behind a proxy, all clients share that address, so the proxy must limit each client.

The log is one JSON line for each request, with the route template, the status, and the error code. It holds no address, ID, token, or body.

## Warning: restoring a backup

**If you restore the database from a backup, clients report a rollback and stop syncing.** The storage contract says that history never changes (ST-6), and a restored backup breaks that. No vault data on the devices is lost. A device that has the missing operations can send them again, as [the repair](../docs/specs/sync-protocol.md#what-the-client-does) describes.

## Checks

[`scripts/checks/server`](../scripts/checks/server) runs everything, and [`scripts/check`](../scripts/check) calls it.

- `src/core` holds the protocol. It compiles without Node types, so it can use only web platform APIs.
- `src/node` holds the SQLite adapter, the HTTP bridge, and the entry point.
- `test` holds unit, vector, and property tests. They also run against broken stores and a broken key check, and pass only if those fail.
- `conformance` tests a running server over HTTP. It has its own encoder, and a lint rule stops it from importing `src`.

Two groups of the conformance suite cover less than the protocol asks for:

- **Vectors** sends every key through `device_add`, and a mixed-order key through a session and a `genesis`. The server chooses the message of a session signature, so the signature vectors run only in `test`.
- **Crashes** kills the process after a `201`, not at each step of an append.

## Interpretations

The protocol leaves these points open. The server does the following:

- **Encoding.** Header and head statement are their fields in table order, 131 and 98 bytes. The lists in `epoch_change` are in ascending order of device ID.
- **Success.** Challenges and sessions return `201`. Create and append return `{ "head": { "seq", "hash" } }`. A repeated create returns the head of the `genesis`, and a repeated append returns the current head.
- **`400` or `422`.** Bytes that do not decode as a header, signature, or head statement are `malformed_request`. A decoded operation that breaks a rule is `invalid_operation`, including a batch that is not chained or has two `device_add` operations.
- **`400`.** This also covers an unknown route or method, an empty batch, a content type other than `application/json`, a missing `after`, an unknown query parameter, and a head statement with another version or vault ID.
- **`401`.** A missing or bad session token is `session_expired`. A head statement for another device, or with a bad signature, is `authentication_failed`.
- **Head statements.** One with an equal `seq` replaces the stored one. Fetch returns only those of current members.
- **JSON escapes.** A request body with a backslash is `malformed_request`. No valid request needs an escape, and `JSON.parse` in Node 26.8.1 can return a wrong name for an escaped key, which would hide a duplicate.
- **Padding.** The server does not check payload sizes against the five padding sizes, because they are not part of log validity.

## Not implemented

| Part | Reason |
| --- | --- |
| Enrollment replies | A separate change. Those routes return `400`. |
| Cloudflare, Vercel, and Postgres adapters, and a Docker image | Each needs its own adapter and a run of the conformance suite. |
| A crash at each step of an append | Needs fault injection below SQLite. |
| The limits on Workers Free | Needs a deployment. |
| The client half of the conformance suite | Needs the app. |
