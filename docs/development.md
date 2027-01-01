# Development

The repository holds a trial prototype. Work on the full product does not start until the gate in [ROADMAP.md](../ROADMAP.md) passes. Contributors and coding agents should also read [AGENTS.md](../AGENTS.md).

## Layout

| Path | Contents |
|---|---|
| `cmd/egressguard/` | Command line: `run`, `policy validate`, `doctor`, `version`, `help` |
| `cmd/fakeagent/` | Fake agent and fake API for the `secret` and `loop` demos |
| `internal/policy/` | Policy loading, validation, host normalization and matching |
| `internal/proxy/` | Loopback proxy for plain HTTP and `CONNECT` |
| `internal/scan/` | Secret patterns: block and redact |
| `internal/limits/` | Request caps and loop detection |
| `internal/audit/` | JSONL decision log |
| `internal/launcher/` | Starts the command, sets its proxy variables and cleans up |
| `demos/` | Demo policy |
| `examples/` | Starter policy for coding agents, and an example of the full policy format |
| `schemas/` | JSON Schema for the policy format |

`examples/egress-policy.example.json` uses fields that the prototype validates but does not apply. The [threat model](THREAT_MODEL.md#policy-fields-with-no-effect) lists them.

## Build and test

You need Go 1.24 or newer. The module uses only the standard library, so there is no `go.sum` and nothing to download.

```sh
go build -o bin/ ./cmd/...
go test -race ./...
go vet ./...
gofmt -l .        # prints nothing when the code is formatted
```

`go test -race` needs a C compiler. Without one, run `go test ./...`.

The policy loader, destination matcher, host normalization, request scanner,
rate limiter, child environment, proxy request handling and audit serializer
have fuzz targets (`FuzzParse`, `FuzzDecide`, `FuzzNormalizeHost`, `FuzzRequest`,
`FuzzLimiter`, `FuzzChildEnv`, `FuzzSplitHostPort`, `FuzzRemoveHopHeaders` and
`FuzzRecordSerialization`) seeded with valid, trailing-token, duplicate-key,
malformed-host, IPv6, matching, secret-placement, limit, environment-case,
header/host and record-serialization cases. CI runs the seed corpus as part of
`go test`; run longer fuzzing sessions locally with:

```sh
go test -fuzz=FuzzParse -fuzztime=10s ./internal/policy
go test -fuzz=FuzzDecide -fuzztime=10s ./internal/policy
go test -fuzz=FuzzNormalizeHost -fuzztime=10s ./internal/policy
go test -fuzz=FuzzRequest -fuzztime=10s ./internal/scan
go test -fuzz=FuzzLimiter -fuzztime=10s ./internal/limits
go test -fuzz=FuzzChildEnv -fuzztime=10s ./internal/launcher
go test -fuzz=FuzzSplitHostPort -fuzztime=10s ./internal/proxy
go test -fuzz=FuzzRemoveHopHeaders -fuzztime=10s ./internal/proxy
go test -fuzz=FuzzRecordSerialization -fuzztime=10s ./internal/audit
```

Tests use local servers and generated fake secrets. Do not add tests that call public services or use real keys.

Run the demos as described in [PROTOTYPE.md](../PROTOTYPE.md#demos). Each exits with 0 if the guard behaved as expected and 1 if it did not.

## Private notes

Interview notes, testimonials, contact details and other material that should
not be public belong in `docs/private/`. That folder is ignored by git and is
not part of the repository or any build. Never put real credentials or customer
data in tracked files or tests.

## Continuous integration

[`ci.yml`](../.github/workflows/ci.yml) runs on pushes to `main`, on pull requests and on demand.

| Job | Runner |
|---|---|
| `Go test (linux-amd64)` | `ubuntu-24.04` |
| `Go test (linux-arm64)` | `ubuntu-24.04-arm` |
| `Go test (macos-amd64)` | `macos-26-intel` |
| `Go test (windows-amd64)` | `windows-latest` |
| `Go checks` | `ubuntu-24.04` |

Each `Go test` job checks formatting, vets, runs the tests with the race detector and builds the programs. It then validates the policies in `demos/` and `examples/`, runs both demos, and checks that the guard blocks `curl`. The Windows job also runs the tester guide's commands in Windows PowerShell.

`Go checks` passes only if every `Go test` job passes. Use it as the required check for branch protection.

Actions are pinned to commit SHAs. Dependabot proposes updates every week.

CI does not cover WSL2, macOS on Apple silicon, or connections to real services. There is no release workflow.
