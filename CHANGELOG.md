# Changelog

All notable changes to Agent Egress Guard are documented in this file. The
project is a time-boxed probe with no released version or tags yet; entries
describe the probe workspace on `main`.

## [Unreleased]

Initial probe state for EG-002/EG-003 (watchlist; see `ROADMAP.md` for the
probe gate). No binary releases or packaged versions have been published.

### Added

- Loopback-only cooperative HTTP proxy started by
  `egressguard run --policy <file> --log <file> -- <agent command>`, with
  destination allow/deny matching on normalized host, optional port list and
  optional scheme; exact host rules outrank `*.domain` wildcards and unknown
  hosts follow `default_action`.
- Deterministic per-minute request cap for allowed destinations, request-body
  regex `block`/`redact` actions for text/JSON bodies (block wins over redact),
  and `CONNECT` allow/deny by host/port without TLS interception.
- Local metadata-only JSONL audit records (no bodies, headers or query strings;
  `0700` directories and `0600` files) and cleanup of the listener, in-flight
  requests, hijacked tunnels and child process on success, crash and interrupt.
- `cmd/egressguard` probe CLI (`run`, `help`), `examples/fakeagent`,
  `examples/localserver`, `examples/probe-policy.json`, and `scripts/demo.sh`
  with `fake-secret` and `loop` demos that use generated fake tokens and fail if
  a token appears in audit or server output.
- Unit and integration tests under `cmd/` and `internal/` covering policy
  matching, redaction/blocking, per-minute limits, CONNECT tunnels, audit
  metadata and cleanup paths.
- Probe documentation: `docs/PROBE.md` (status, verification, interview guide,
  gate scorecard) and `docs/THREAT_MODEL.md` (what the probe enforces and does
  not enforce).
- Repository hygiene: Apache-2.0 `LICENSE`, `SECURITY.md`, this changelog,
  `docs/development.md`, `.github/workflows/ci.yml` (Linux amd64/arm64, macOS
  amd64 and Windows amd64 `gofmt`/`go vet`/`go test -race`/`go build` plus an
  aggregate `Go checks` job), `.github/dependabot.yml` for SHA-pinned GitHub
  Actions and `.gitattributes` line-ending rules.

### Known limitations in this release

- This is a cooperative proxy, not a sandbox or TLS-intercepting MVP; agents
  can bypass it by ignoring proxy variables or using raw sockets.
- Not implemented: TLS MITM/per-session CA, OS keychain credential injection,
  `ask` approvals, full-MVP limits (total/concurrency/retry/loop/spend),
  IPv6/IDN wildcard and CIDR matching, audit retention, and native Windows
  runtime verification (Windows cross-compiles; CI now runs native checks).
- No release workflow or packaging: the workspace has no version/tag and may be
  archived if the probe gate in `ROADMAP.md` is not met.
