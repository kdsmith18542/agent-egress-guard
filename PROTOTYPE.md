# Probe prototype (EG-002, EG-003)

This is the small prototype for the one-week probe in [ROADMAP.md](ROADMAP.md#phase-0--one-week-probe). It is not the MVP. It exists to put something in front of the 5 install testers and to record the two demos.

Go standard library only. No network calls of its own, no telemetry, no system certificate changes.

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
```

`run` starts a proxy on `127.0.0.1` with a random port and a per-session token, sets `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` (both letter cases) for the command, removes any inherited `NO_PROXY`, runs the command, and stops the proxy when the command exits. The command's exit code is passed through. An invalid policy stops the session before the command starts.

The policy file uses the same format as [schemas/egress-policy.schema.json](schemas/egress-policy.schema.json).

## What it enforces

| Area | Plain HTTP | HTTPS (CONNECT tunnel) |
|---|---|---|
| Destination allow / deny by host, port, scheme | Yes | Yes |
| Unknown hosts use `default_action` | Yes | Yes |
| `ask` | Treated as deny (no prompts yet) | Same |
| Secret patterns (`block` / `redact`) | URL, header values, body when `body_scan` is on | Host name only (block patterns) |
| Requests per minute, total per session | Yes | Yes (one per tunnel) |
| Loop detection (same method, URL and body repeated) | Yes | No: contents are not visible |
| Local JSONL log | Yes | Yes, marked `"uninspected": true` |

Rule order: when several destination rules match, deny wins over ask, and ask wins over allow. `*.example.com` matches subdomains, not `example.com` itself. Non-ASCII host names must be written in punycode; numeric forms like `127.1` are rejected so they cannot slip past an IP rule.

Bodies larger than 1 MiB are blocked when `body_scan` is on, rather than forwarded unscanned. A value that can be found but not removed by a `redact` pattern (for example a percent-encoded key) is blocked.

The log holds metadata only: time, session, method, host, port, URL path, decision, rule, reason, status and byte counts. It never holds bodies, header values or query strings, and secret-pattern matches in the host or path are replaced with `[REDACTED:name]`. Logs go to the user's cache directory (`egressguard doctor` prints it), are readable only by the user, and files older than `retention_days` are deleted at the start of the next session.

## What it does not enforce

- **This is not a sandbox.** It only sees traffic from programs that honor the proxy settings. A program can unset them, pass `--noproxy`, open its own sockets, or use non-HTTP protocols, and nothing stops it.
- Nothing inside HTTPS tunnels is inspected (no TLS interception in the probe, by design).
- `max_concurrent_requests`, `max_retries_per_request`, `max_spend_usd`, credential injection and approvals are read from the policy but not applied.
- The proxy does not chain to another proxy, so it does not work behind a corporate proxy yet.
- Go programs (including `fakeagent`) skip proxies for `localhost` and `127.0.0.1` targets on their own, which is why `fakeagent` names the proxy explicitly.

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

```text
go test -race ./...
go vet ./...
gofmt -l .
```

Tests use only local test servers and generated fake secrets. They check that fake secrets never reach the upstream, the log or error messages; that denied hosts are never contacted; that the proxy listens on loopback only and needs its token; that proxy credentials are not forwarded; and that the listener and open tunnels are gone when the session ends.

Not yet tested on Windows 11 or WSL2; the code builds for Windows.
