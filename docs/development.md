# Development

Agent Egress Guard is in the one-week probe phase (EG-002/EG-003). The probe
is a cooperative HTTP proxy, **not a sandbox**; see
[`THREAT_MODEL.md`](THREAT_MODEL.md) for the exact boundary and
[`PROBE.md`](PROBE.md) for the probe gate. Do not scaffold the full MVP until
the gate in `ROADMAP.md` passes.

## Layout

| Path | Contents |
| --- | --- |
| `cmd/egressguard/` | probe CLI (`run`, `help`) and CLI tests |
| `internal/policy/` | policy schema validation, host normalization and allow/deny matching |
| `internal/proxy/` | loopback HTTP proxy, per-minute cap, body block/redact and CONNECT allow/deny |
| `internal/redact/` | regex redaction helpers |
| `internal/audit/` | metadata-only JSONL audit writer |
| `internal/launcher/` | child launch, proxy environment wiring, signal handling and cleanup (`signals_unix.go`, `signals_windows.go`) |
| `examples/` | local test server, fake agent, `probe-policy.json` and the full-MVP example policy |
| `scripts/demo.sh` | local `fake-secret` and `loop` demos with fake-token leak checks |
| `docs/` | `PROBE.md` (status, verification, interview guides, scorecard) and `THREAT_MODEL.md` |
| `schemas/` | policy JSON schema (full-MVP shape; the probe loader only accepts probe-compatible policies) |
| `SPEC.md`, `ROADMAP.md`, `RESEARCH.md` | product, probe plan and market notes |

## Building and testing

The module is `egressguard` and requires the Go version in `go.mod` (1.27.5).
It uses only the Go standard library, so there is no `go.sum`, no dependency
download and no Docker requirement. Bash is needed for `scripts/demo.sh`
(Linux, macOS or WSL2).

```sh
gofmt -l .                      # must print nothing
go vet ./...
go test -race -count=1 ./...
go build ./...
go run ./cmd/egressguard help

# Probe demos against local test servers and generated fake tokens
./scripts/demo.sh fake-secret   # denied host, blocked body, redacted body
./scripts/demo.sh loop          # repeated requests trip the per-minute cap
./scripts/demo.sh               # both

# Cross-compile check for Windows (runtime verification is still native-CI/local)
GOOS=windows GOARCH=amd64 go build ./...
```

`scripts/demo.sh` starts `examples/localserver` on `127.0.0.1:18080`, builds
`egressguard`, `localserver` and `fakeagent` into a temporary directory, runs
the selected probe session(s), prints the metadata-only audit log, and fails if
a generated fake token (`sk-test-…` or `redact-me-…`) appears in the audit log
or the test server output. It cleans up the server process and temporary
directory on exit.

Tests run against local test servers only: no public services, real API keys
or external network access. `internal/launcher/signals_unix.go` handles
`SIGINT`/`SIGTERM`; `signals_windows.go` handles `os.Interrupt`.

## Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main`, pull requests and
`workflow_dispatch`, with `contents: read` and concurrency cancellation. Every
job is a native Go check; there is no Docker job because the probe needs no
Docker or external services.

| Job | Runner | Checks |
| --- | --- | --- |
| `go-test` (`Go test (<name>)`) | `ubuntu-24.04` (`linux-amd64`) | `gofmt -l .`, `go vet ./...`, `go test -race -count=1 ./...`, `go build ./...` |
| `go-test` (`Go test (<name>)`) | `ubuntu-24.04-arm` (`linux-arm64`) | same |
| `go-test` (`Go test (<name>)`) | `macos-26-intel` (`macos-amd64`) | same |
| `go-test` (`Go test (<name>)`) | `windows-latest` (`windows-amd64`) | same (run steps use `shell: bash`) |
| `go-checks` (`Go checks`) | `ubuntu-24.04` | Aggregate check that requires every matrix job to end in `success`; use this as the required branch-protection check |

The workflow uses Go from `go-version-file: go.mod` via `actions/setup-go`
with `cache: false` (there is no `go.sum` to cache). All Actions are pinned to
full commit SHAs with their version in a comment; `.github/dependabot.yml`
groups weekly GitHub Actions updates into one PR and updates the SHA and
comment together. `shell: bash` is used on every runner so the format/vet/test
commands behave the same on Windows as on Unix.

## Demos and verification

Expected demo behaviour with `examples/probe-policy.json`:

- `fake-secret`: a fake key to `blocked.invalid` gets a destination-deny `403`;
  a fake key in an allowed-host body gets a `403` from the block rule; a
  redact-pattern body gets `200` with the secret replaced before reaching the
  local server. The script greps the audit log and server output for generated
  fake tokens and fails on a match.
- `loop`: five repeated requests; the first three succeed, the last two return
  `429` with the per-minute limit reason and records `action: "limit"`.

The full-MVP example (`examples/egress-policy.example.json`) uses `ask` and
credential references and must fail closed in the probe loader. Do not add
real credentials or external-network tests to the probe.

## Releases and packaging

There is no release workflow or version tag. This is a watchlist probe;
`CHANGELOG.md` records the initial probe state only.

## Limitations

- `scripts/demo.sh` is a local Bash verification script and is not run in CI;
  it uses port `127.0.0.1:18080`.
- Dependabot tracks GitHub Actions only; the Go module uses the standard
  library and has no `go.sum`.
- CI runs `go vet` and `-race` tests; there is no SAST, fuzzing, coverage gate
  or release signing.
