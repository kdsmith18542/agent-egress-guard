# Security policy

## Supported versions

Agent Egress Guard is a one-week research probe, not a supported product. There
are no releases or supported versions. Security fixes, if any, go to `main`;
the workspace may be archived if the probe gate in `ROADMAP.md` is not met.

## Reporting a vulnerability

Please don't report a vulnerability in a public issue, pull request or
discussion. [Report it privately on GitHub](https://github.com/kdsmith18542/agent-egress-guard/security/advisories/new)
instead. You need a GitHub account, and only you and the maintainer can see the
report.

Please include:

- the commit and Go version, the operating system and processor type
- the command, policy or audit snippet that shows the problem, using generated
  fake tokens and local test servers
- what an attacker or local process could do

Don't send real API keys, credentials, production logs or other secrets.
Reproduce with fake tokens and local test servers only, and don't test against
public services.

The maintainer will answer in the report on a best-effort basis. Please keep
the problem private until a fix is out. The published advisory can credit you if
you like.

## What counts as a vulnerability

The probe is a cooperative HTTP proxy, not a sandbox. See
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the enforced boundary.

Examples in scope for the probe:

- a request that the loaded probe policy should deny, block, redact or cap is
  allowed, or a matched fake secret leaks into the audit log, error output,
  response or a request forwarded to the local test server
- the audit log records request/response bodies, headers, query strings or
  secrets, or uses permissions wider than `0700` directories and `0600` files
- the proxy binds beyond loopback, leaves listeners/temp files/child processes
  behind on success, crash or interrupt, or the policy loader accepts
  unsupported full-MVP fields (`ask`, credential injection) instead of failing
  closed
- malformed policy JSON causes a panic or bypasses validation, or host/port/
  scheme matching and wildcard precedence disagree with the documented rules
- a native-platform issue in `go test -race` or the proxy cleanup paths that
  breaks the documented Linux/macOS/Windows behaviour

These are known probe limitations and not vulnerabilities by themselves:

- the wrapped agent can bypass the proxy by unsetting or ignoring proxy
  environment variables, opening raw sockets or using non-HTTP protocols; this
  is cooperative enforcement, not a hard boundary
- allowed HTTPS `CONNECT` tunnels are opaque: there is no TLS interception,
  per-session CA, or body scanning/redaction inside them
- body redaction is best-effort regex matching over text/JSON bodies and can be
  evaded by encoding, compression or binary payloads
- no OS keychain credential injection, `ask` approvals, total/concurrency/retry/
  loop/spend limits beyond `max_requests_per_minute`, IPv6/IDN wildcard or CIDR
  matching, or automatic audit retention/purge
- no persistent CA/system trust changes, telemetry, network upload or remote
  audit storage
- Windows was cross-compiled in the probe notes; native Windows runtime
  verification is still pending (CI runs the Go checks on Windows once run)

## Scope

This policy covers the probe prototype in `cmd/` and `internal/` only. The
research documents, policy schema and full-MVP example under `examples/` are
not implemented features; `examples/egress-policy.example.json` is expected to
fail closed in the probe.
