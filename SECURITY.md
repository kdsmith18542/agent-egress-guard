# Security policy

## Supported versions

Agent Egress Guard is a trial prototype with no releases. Security fixes go to
`main`.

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

The guard is a cooperative proxy, not a sandbox. The
[threat model](docs/THREAT_MODEL.md) says what it enforces.

In scope:

- a request through the proxy that the policy should deny, block, redact or
  limit, but that is forwarded
- a secret that matches a pattern and still reaches the log, an error message
  or, for plain HTTP, the destination
- request or response bodies, header values or query strings in the log
- a log file that the guard creates on Linux or macOS with permissions wider
  than `0600`, or a folder wider than `0700`
- a proxy that listens beyond `127.0.0.1`, accepts requests without the session
  token, forwards the token, or keeps listening after the session ends
- an invalid policy that is accepted, or a policy or request that crashes the
  guard

Not in scope, because these are documented limits:

- bypassing the proxy by ignoring its settings, opening sockets or using
  protocols other than HTTP
- anything inside an allowed `CONNECT` tunnel
- secrets that are encoded, compressed, split or not covered by a pattern
- policy fields listed in the threat model as having no effect

This policy covers the code in `cmd/` and `internal/`.
