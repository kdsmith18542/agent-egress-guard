# Changelog

Notable changes to Agent Egress Guard. There are no releases or version tags yet.

## Unreleased

### Added

- `egressguard run`: runs a command behind a proxy on `127.0.0.1` with a random port and a token for each session, and passes its exit code through.
- Destination rules by host, port and scheme, with `*.` wildcards for subdomains. Deny wins over ask, and ask over allow. Hosts with no rule use `default_action`.
- Caps on requests per minute and per session, and loop detection for repeated plain-HTTP requests.
- Secret patterns for plain HTTP that block or redact matches in the URL, header values and body.
- `CONNECT` tunnels for HTTPS, checked by host and port.
- Local JSONL log of decisions, without bodies, header values or query strings, and with a retention period.
- `egressguard policy validate`, `doctor` and `version`.
- `fakeagent` with the `secret` and `loop` demos.
- Starter policy for coding agents: `examples/coding-agent.policy.json`.
- Tester guide, threat model, security policy and development guide.
- CI on Linux amd64 and arm64, macOS amd64 and Windows amd64, including both demos.
- Policy parser, destination matcher, host normalization, request scanner, rate limiter, child environment, proxy request handling and audit serializer fuzz targets (`FuzzParse`, `FuzzDecide`, `FuzzNormalizeHost`, `FuzzRequest`, `FuzzLimiter`, `FuzzChildEnv`, `FuzzSplitHostPort`, `FuzzRemoveHopHeaders`, `FuzzRecordSerialization`) with valid, malformed, generated-fake-secret, deterministic-clock, environment-case, header/host and record-serialization seeds, plus focused tests for host normalization, wildcards, ports/schemes, IPv6 matching edges, case-insensitive proxy environment stripping, host/port edge cases, hop-by-hop header removal, proxy credential stripping and metadata-only audit records.

### Fixed

- Streamed plain-HTTP responses, such as those from a local model server, arrive as they are sent instead of all at once at the end.
- Policy loading rejects trailing closing brackets (`}` or `]`) after the JSON object instead of accepting the file.
- `egressguard run --help` exits with status 0 after printing the run flags.
- Plain-HTTP request trailers are no longer forwarded; previously they bypassed header/body scanning when `body_scan` was off.
- Secret patterns now check plain-HTTP header names as well as values; a matching header name is blocked because it cannot be redacted.
- Policy JSON with duplicate object keys, at the top level or nested, is rejected instead of letting the last value win.
- If a session log write fails after opening, the guard prints a warning to stderr when the session exits without changing the command's exit code.
- Added regression tests for audit log JSONL appends and file permissions, policy trailing data, and proxy/child cleanup after session cancellation.
- Added fake-agent demo tests (pass/fail secret and loop paths), CLI path/usage-error tests, and end-to-end CLI tests for blocked-request logging, exit code propagation, fake-secret body/path/header/header-name/query handling, redact-action body/path/query/header placeholders and audit names, CONNECT allow/deny audit records with listener cleanup, streaming plain-HTTP passthrough, loop/per-minute/max-total 429 limit enforcement without forwarding blocked repeats, audit-disabled child environment replacement with case-insensitive inherited proxy/NO_PROXY stripping, default session log retention/pruning with audit-disabled runs creating no session log, default-action ask denial with clear reason/audit records, invalid-host rejection without upstream contact, unauthenticated proxy retry 407 rejection with no logged decision, destination port/scheme mismatch denials without upstream contact, oversized `body_scan` rejection with `body_scan` audit records, `redaction.enabled=false` / `body_scan=false` scoping behavior, upstream dial-failure 502 responses with `error` audit records and listener cleanup, fail-closed blocking of percent-encoded redact-pattern secrets, fail-closed blocking of redact-pattern secrets in header names, CONNECT hostname block-pattern rejection with scrubbed audit hosts, loop false-positive controls for distinct bodies/paths, listener/log cleanup after nonzero child exit, metadata-only audit logging under `audit.body_mode: "full"`, and doctor output listing unenforced policy fields.

### Known limitations

- This is a cooperative proxy, not a sandbox. Programs can ignore it.
- HTTPS contents are not inspected.
- Approval prompts, credential injection, and the concurrency, retry and spend limits are not implemented.
- The guard cannot run behind another proxy.
- WSL2 and macOS on Apple silicon are not tested.
