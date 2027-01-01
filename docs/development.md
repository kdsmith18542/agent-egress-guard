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

### Platform status

- Linux amd64 (and WSL2) was verified locally for the probe demos and tests;
  see `docs/PROBE.md`.
- Windows was cross-compiled with `GOOS=windows GOARCH=amd64 go build ./...` in
  the probe notes; native Windows runtime verification is covered by the new
  CI matrix once it runs on GitHub.
- Linux arm64 and macOS Intel (amd64) native runs are added by the CI matrix;
  they were not part of the original local probe verification.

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

There is no release workflow or version tag for this workspace. It is a
watchlist probe with a commitment rule: do not build the full product unless
the probe gate in `ROADMAP.md` produces strong pull. A GitHub release workflow
is intentionally omitted because there is no versioned artifact, packaging
format or compatibility promise to publish yet. If the probe passes and a
release is justified, add a version/tag convention, a manual release workflow
that builds archives with checksums and provenance, and update `CHANGELOG.md`;
until then `CHANGELOG.md` records the initial probe state only.

## Known gaps and follow-ups

- **CI demo coverage:** `scripts/demo.sh` is a local verification step and is
  not run in CI; it uses Bash and a fixed local port (`127.0.0.1:18080`). Add a
  Linux-only CI step if demo drift becomes a risk.
- **Native platform verification:** Linux amd64 was verified locally; Windows
  only cross-compiled; macOS Intel and Linux arm64 are added via CI. Confirm
  the first CI run on all four runners before claiming native support broadly.
- **Dependencies:** the module is stdlib-only, so Dependabot tracks only GitHub
  Actions (no `gomod` updates). There is no release workflow or package
  registry metadata, and `schemas/`/full-MVP docs remain design inputs.
- **Security automation:** `go vet` and `-race` tests run in CI, but there is
  no CodeQL/SAST workflow, fuzzing for the policy JSON parser, coverage gate,
  or signed release/provenance pipeline. `SECURITY.md` is scoped to the probe's
  cooperative-proxy limitations and GitHub private advisories.
- **README badges:** not added because `README.md` has uncommitted local edits.
  After those edits land, add a CI badge for `.github/workflows/ci.yml` and an
  Apache-2.0 license badge, and link this guide from the README docs list.
