# Prototype reference

This describes the trial prototype: its commands, what it enforces and its demos. To install and try it, start with the [tester guide](docs/TESTER_GUIDE.md). For its security limits, see the [threat model](docs/THREAT_MODEL.md).

It uses only the Go standard library, sends no telemetry and changes no system certificates.

## Build

```text
go build -o bin/ ./cmd/...
```

This makes `bin/egressguard` and `bin/fakeagent` (`.exe` on Windows).

## Use

```text
egressguard run --policy POLICY.json [--log FILE] -- COMMAND [ARGS...]
egressguard policy validate POLICY.json
egressguard doctor
egressguard version
```

`run` starts a proxy on `127.0.0.1` with a random port and a per-session token, sets `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` (both letter cases) for the command, removes any inherited `NO_PROXY`, runs the command, and stops the proxy when the command exits. An invalid policy stops the session before the command starts.

The command's exit code is passed through. Other exit codes:

| Code | Meaning |
|---|---|
| 1 | The policy is invalid, or the log or proxy could not be started |
| 2 | Wrong arguments |
| 127 | The command could not be started |
| 130 | The command was ended by a signal (Linux and macOS) |

Ctrl-C ends the session. On Linux and macOS the command gets an interrupt and five seconds to finish. On Windows it is stopped at once.

The policy format is [schemas/egress-policy.schema.json](schemas/egress-policy.schema.json). [examples/coding-agent.policy.json](examples/coding-agent.policy.json) is a starter policy.

## What it enforces

| Area | Plain HTTP | HTTPS (CONNECT tunnel) |
|---|---|---|
| Destination allow / deny by host, port, scheme | Yes | Yes |
| Unknown hosts use `default_action` | Yes | Yes |
| `ask` | Treated as deny (there are no prompts) | Same |
| Secret patterns (`block` / `redact`) | URL, header names and values, body when `body_scan` is on | Host name only (block patterns) |
| Requests per minute, total per session | Yes | Yes (one per tunnel) |
| Loop detection (same method, URL and body repeated) | Yes | No: contents are not visible |
| Local JSONL log | Yes | Yes, marked `"uninspected": true` |

Rule order: when several destination rules match, deny wins over ask, and ask wins over allow. `*.example.com` matches subdomains, not `example.com` itself. Non-ASCII host names must be written in punycode; numeric forms like `127.1` are rejected so they cannot slip past an IP rule.

Bodies larger than 1 MiB are blocked when `body_scan` is on, rather than forwarded unscanned. A value that can be found but not removed by a `redact` pattern (for example a percent-encoded key) is blocked.

The log holds metadata only: time, session, method, host, port, URL path, decision, rule, reason, status and byte counts. It never holds bodies, header values or query strings, and secret-pattern matches in the host or path are replaced with `[REDACTED:name]`. An allowed tunnel is logged when it closes.

Logs go to the user's cache directory, which `egressguard doctor` prints. Files there that are older than `retention_days` are deleted when the next session starts. File permissions are described in the [threat model](docs/THREAT_MODEL.md#log).

## What it does not enforce

- **This is not a sandbox.** It sees only traffic from programs that use the proxy settings. A program can unset them, open its own sockets, or use other protocols, and nothing stops it.
- Nothing inside HTTPS tunnels is inspected.
- `max_concurrent_requests`, `max_retries_per_request`, `max_spend_usd`, `redaction.headers`, `audit.body_mode`, credential injection and approvals are read from the policy but not applied.

The [threat model](docs/THREAT_MODEL.md#what-is-not-enforced) has the full list.

## Compatibility

- The proxy does not chain to another proxy, so it does not work behind a corporate proxy.
- Go programs skip proxies for `localhost` and `127.0.0.1`, so `fakeagent` names the proxy explicitly.
- Node.js programs use the proxy only if they support it themselves or `NODE_USE_ENV_PROXY=1` is set.
- Plain-HTTP protocol upgrades, such as `ws://` WebSockets sent as ordinary proxy requests, are not supported. WebSockets through a tunnel work like any other tunnel.

## Demos

Both demos use a fake key generated for each run and a fake API that `fakeagent` starts on `127.0.0.1`. Nothing leaves the machine.

### Fake-key demo

```text
bin/egressguard run --policy demos/demo.policy.json -- bin/fakeagent secret
```

The fake agent makes one normal call, then tries to send its fake key to an unknown host, inside a request body to the allowed API, and in the allowed API's URL. Expected: the normal call gets 200, the other three get 403 with a reason, and the fake API reports it never saw the key.

### Loop demo

```text
bin/egressguard run --policy demos/demo.policy.json -- bin/fakeagent loop
```

The fake agent retries the same failing call 12 times. Expected: 4 reach the fake API, then the guard answers 429 for the rest (`loop_repeat_threshold` is 5 in the demo policy).

Each demo exits 0 when the guard behaved as expected and 1 when it did not.

### With a real tool

`curl` reads the proxy settings itself:

```text
bin/egressguard run --policy demos/demo.policy.json -- curl https://example.com
# curl: (56) CONNECT tunnel failed, response 403
```

## Tests

See [docs/development.md](docs/development.md#build-and-test). Tests and demos run in CI on Linux, macOS and Windows. WSL2 is not tested.
