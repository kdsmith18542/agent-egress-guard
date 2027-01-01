# Agent Egress Guard — Agent Instructions

## Read first

1. [README.md](README.md)
2. [SPEC.md](SPEC.md)
3. [ROADMAP.md](ROADMAP.md)
4. [RESEARCH.md](RESEARCH.md)
5. The policy schema and example under `schemas/` and `examples/`.

## Current phase

**Watchlist — one-week probe only.** Do not scaffold the full Go application, a desktop UI or enterprise features until the owner explicitly passes the probe gate in [ROADMAP.md](ROADMAP.md). If asked to help with validation, work on interview notes, probe prototype scope, fake-agent demo scripts, policy reviews or compatibility research.

## If asked to build the probe or MVP

- Use Go. Keep the proxy loopback-only and the default policy deny-by-default for unknown hosts unless the user selects an ask mode.
- **Do not overclaim.** In cooperative mode, the agent can bypass the proxy by unsetting env vars or opening raw sockets. Never call this a sandbox, a hard boundary, or protection against a malicious local process. `doctor` and docs must say what is enforced.
- Use per-session, ephemeral CAs. Do not silently install a persistent CA into system trust stores. Clean up certificates, proxy listeners, temporary files and child processes on all exit paths.
- Never write secrets (real or realistic) into policies, logs, errors, tests or docs. Tests must use generated fake secrets and assert they never leave the allowed path or appear in audit records.
- Default audit logging: metadata only, no request/response bodies; redact Authorization/Cookie/API-key headers; local-only; no telemetry.
- Prefer credential injection/placeholder tokens over regex redaction where possible; treat redaction as best-effort.
- Do not add network upload, analytics, crash reporting or cloud accounts without explicit instruction.
- Verify with local test servers rather than real third-party APIs. Do not test against public services or use real API keys.
- Prefer small, auditable packages; use proven TLS/proxy building blocks. Any custom MITM code needs focused security tests and review.
- Check the working tree before making changes; do not overwrite uncommitted work.

## Tests and hygiene

- Table tests for policy matching (allow, deny, unknown, wildcard, edge cases).
- Fake-secret test: secret must not appear in server-side request, logs, files or stderr.
- Limit/loop tests: requests blocked with a clear reason; hard cap stops traffic; false-positive controls.
- Cleanup tests after success, agent crash and kill switch.
- Keep interview notes, testimonials and other private material in the git-ignored `docs/private/` folder, never in tracked files.
- `go test -race ./...`, `go vet ./...`, `gofmt -l .` must be clean.

## Definition of done

- Ticket acceptance criteria met; docs and policy schema updated.
- [Threat model](docs/THREAT_MODEL.md) updated for changes touching TLS, CA handling, keychain, logs or proxy behavior.
- No claim stronger than the implementation supports.

## Commands

```text
go test -race ./...
go vet ./...
gofmt -l .
go run ./cmd/egressguard run --help   # exits 0 after printing run flags
```

