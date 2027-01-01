# Threat model

This describes the prototype in `cmd/` and `internal/`. Features in [SPEC.md](../SPEC.md) that are not listed here are not implemented.

## Purpose

Agent Egress Guard limits where a cooperating program connects and how often. It helps with mistakes, such as an agent that calls an unexpected host or retries in a loop, and with prompt injection as long as the agent's requests still go through the proxy.

**It is not a sandbox.** It does not contain a malicious program, or an agent that runs commands which ignore the proxy.

## Trust boundary

| Trusted | Not trusted |
|---|---|
| The operating system and your user account | Destinations the agent asks for |
| The `egressguard` program and the policy file | The contents of the agent's plain-HTTP requests |
| The launched program, to keep using the proxy settings | |

The guard, the agent and the log all run as the same user. A program with that access can change the policy before the next session, edit or delete logs, or stop the guard.

## What is enforced

For traffic that reaches the proxy:

| Control | Plain HTTP | HTTPS and other `CONNECT` tunnels |
|---|---|---|
| Host, port and scheme rules | Yes | Yes, as scheme `https` |
| Requests per minute and per session | Each request | Each tunnel |
| Loop detection | Same method, URL and body | No |
| Secret patterns | URL, header names and values, and the body if `body_scan` is on | `block` patterns on the host name |

- **Invalid policies stop the session.** Unknown fields, missing fields, bad patterns and credential references that are not `keychain:` names are errors, and the command does not start.
- **Deny wins.** If several rules match, deny beats ask and ask beats allow. `ask` is treated as deny.
- **Host names are normalized.** Case, a trailing dot and IPv6 brackets are ignored. Non-ASCII names and numeric forms such as `127.1` are rejected.
- **The proxy is local.** It listens on `127.0.0.1`, on a random port, and requires a random token for each session. The token is not forwarded to destinations.
- **Unscannable bodies are blocked.** With `body_scan` on, a body over 1 MiB is not forwarded. A `redact` match that cannot be removed is blocked.
- **Inherited proxy settings are replaced** for the launched command, and `NO_PROXY` is removed.
- **The session is cleaned up.** When the command exits, the listener and open tunnels close.

## What is not enforced

### Ways around the proxy

- A program can unset the proxy variables, ignore them or open its own sockets.
- SSH, DNS, QUIC and other protocols that are not HTTP are not covered.
- Go programs skip the proxy for `localhost` and `127.0.0.1`. Node.js programs skip it unless they support it or `NODE_USE_ENV_PROXY=1` is set.
- Background processes that outlive the command keep running after the session. The proxy no longer answers them, but they can connect directly.

### Inside tunnels

- HTTPS is not decrypted. Secrets, paths, repeated requests and the real destination behind an allowed host are not visible.
- The guard does not check that a tunnel carries TLS. A client can send plain HTTP through an allowed tunnel, and it is not scanned. Node.js does this for `http://` addresses when `NODE_USE_ENV_PROXY=1` is set.
- One tunnel can carry many requests and counts as one.

### Destinations

- Rules match the name that was requested, not the address it resolves to. A denied IP address can be reached through an allowed name that resolves to it. This matters most when `default_action` is `allow`.
- Data can be sent to any allowed host. A rule for a shared service, such as GitHub, covers every account on it.
- A rule without `ports` covers every port.

### Secret patterns

- Matching is best-effort. Secrets that are compressed, encoded, split, or not covered by a pattern pass through.
- Header names and values are checked. A matching header name is blocked rather than redacted. Request trailers are not forwarded.
- Responses are not scanned.

### Policy fields with no effect

`max_concurrent_requests`, `max_retries_per_request`, `max_spend_usd`, `redaction.headers`, `credentials`, `credential_ref`, `approvals` and `audit.body_mode` are validated but not applied. The log never holds bodies or header values, whatever `body_mode` says.

## Log

The log is a local JSONL file with the time, session, method, host, port, plain-HTTP path, decision, rule, reason, status and byte counts. It is not sent anywhere.

- Bodies, header values and query strings are never written. Pattern matches in the host or path are replaced with `[REDACTED:name]`.
- A secret in a path that matches no pattern is written as it is.
- On Linux and macOS, new log files have mode `0600` and new folders `0700`. Existing files and folders keep their permissions. On Windows, the log has the permissions of its folder, which by default is in your user profile.
- Files in the default folder that are older than `retention_days` are deleted when the next logged session starts. Files written with `--log` are not deleted.
- If the log cannot be opened, the session does not start. If a later write fails, later records are dropped and a warning is printed to stderr when the session exits; the command's exit code is unchanged.
- Requests refused for a missing or wrong token are not logged.

## Certificates and keys

The guard creates no certificates, changes no trust stores and reads no keychain. The session token is in the environment of the launched command, so other processes of the same user may be able to read it. It is valid until the session ends.
