# Agent Egress Guard — Roadmap and Probe Plan

**Stage:** watchlist · **Rule:** build only the one-week probe until it passes. Do not scaffold the full product before then.

## Milestone overview

| Milestone | Timing | Goal | Exit gate |
|---|---|---|---|
| Phase 0 — Probe | Week 0–1 | Validate pain and test a tiny cooperative proxy | 15 interviews, 5 installs, 2 partners willing to continue |
| Phase 1 — MVP | Weeks 2–7 (only if probe passes) | Local HTTPS proxy, policy, limits, redaction, audit | 5 users retained 2 weeks; 1 paid signal; 30-day retention |
| Phase 2 — Beta | Weeks 8–10 | Harden Windows/WSL2, presets, approvals | 15 weekly active users, 5 retained at 30 days, no secret leaks in tests |
| Phase 3 — Decide | Week 11 | Package/open-source or archive | Paying users or a clear open-source adoption signal |

## Phase 0 — One-week probe

### EG-001 — 15 developer interviews

- **Priority:** P0 · **Work:** Interview developers who run coding, browser-automation or research agents locally. Ask for a specific recent incident: loop, unexpected outbound call, key exposure, or budget surprise. Ask what tools they already use and whether they would install a proxy.
- **Acceptance:** 15 notes; at least 3 concrete incidents; at least 5 people willing to try a prototype; buyer/pricing reactions recorded.

### EG-002 — Minimal proxy prototype

- **Priority:** P0 · **Work:** A localhost HTTP proxy + wrapper; allow/deny host list; basic per-minute limit; JSONL log; one fake-agent demo. No TLS MITM needed at this stage; CONNECT can be allow/denied at the host level.
- **Acceptance:** Fake agent can be allowed or blocked; log records decisions without fake-secret values; prototype runs on Windows or WSL2 and Linux.

### EG-003 — Fake-secret and loop demos

- **Priority:** P0 · **Work:** Demo script with fake API key sent to denied host and a looping request pattern. Show the guard blocking.
- **Acceptance:** Two 60-second demos; no real keys; reproducible from README.

### EG-004 — Harness compatibility interviews

- **Priority:** P1 · **Work:** Speak to 2 agent-harness maintainers about proxy/CA env conventions and where local egress enforcement breaks.
- **Acceptance:** Written notes; identified at least two integration constraints for the MVP.

### EG-005 — Probe decision

- **Priority:** P0 · **Work:** Review against the gate in SPEC/README. Decide: build MVP, narrow (e.g., only Windows/WSL2), or archive.
- **Acceptance:** Written decision with evidence. If fewer than 5 installs or no one continues, archive.

## Phase 1 — MVP (only after probe passes; 4–6 weeks)

### EG-101 — CLI, policy loader and doctor

- **Priority:** P0 · **Work:** `run`, `policy validate`, `doctor`, `review` skeleton; policy schema; clear diagnostics about what is and isn't enforced.
- **Acceptance:** Invalid policy fails closed; `doctor` explains cooperative-mode limits; `go test -race ./...`, `go vet ./...` clean.

### EG-102 — HTTPS proxy and per-session CA

- **Priority:** P0 · **Work:** Loopback proxy for HTTP and CONNECT, TLS MITM for HTTPS, ephemeral session CA passed via child env vars; clean teardown; no system store changes by default.
- **Acceptance:** Local HTTPS test server works through proxy; CA removed/cleaned at exit; certificate errors produce a clear message; test for no proxy listening on non-loopback.

### EG-103 — Policy decision engine

- **Priority:** P0 · **Work:** Host/port/scheme matching with allow/deny/ask; default deny; per-session approve option if approvals included; reason returned to client.
- **Acceptance:** Table-driven tests for allowed, denied, unknown, malformed and Unicode host cases; no wildcard surprises.

### EG-104 — Limits, loop detection and kill switch

- **Priority:** P0 · **Work:** Per-minute/concurrency/total/retry caps; request fingerprinting/windowed loop detection; optional spend estimate; stop session when hard cap reached.
- **Acceptance:** Tests prove deterministic blocks and clear errors; loop false-positive controls; session stops making requests after hard cap.

### EG-105 — Redaction engine and fake-secret tests

- **Priority:** P0 · **Work:** Header/query/body regex redaction/block; default redact Authorization/Cookie/API-key headers; tests with fake secrets.
- **Acceptance:** Fake secrets never reach local test server or appear in logs/errors; per-policy patterns tested; no bodies logged by default.

### EG-106 — Local audit and review

- **Priority:** P0 · **Work:** Local SQLite/JSONL log, redacted, retention config, `review` summary (blocked, top hosts, limit trips), export.
- **Acceptance:** Log query by session/outcome; delete command; default retention policy; no telemetry/network upload.

### EG-107 — Presets and Windows/WSL2 hardening

- **Priority:** P0 · **Work:** Coding-agent, browser-research and package-manager-enabled presets; test in Windows 11 PowerShell and WSL2.
- **Acceptance:** New user gets a working session in under 5 minutes on both environments; docs show limitations and setup.

### EG-108 — Optional credential injection design spike

- **Priority:** P1 · **Work:** Prototype OS keychain-backed injection for one provider if probe interviews show demand. Keep behind a flag.
- **Acceptance:** Real secret absent from agent env/CLI/log; proxy only attaches to allowed destination; decision to ship or defer documented.

## Phase 2 — Beta (weeks 8–10)

### EG-201 — Package and install experience

- **Priority:** P0 · **Work:** GitHub Releases; install docs for Windows/WSL2/Linux; checksums; no silent system CA installs.
- **Acceptance:** Clean-machine install in under 5 minutes; uninstall removes local state per docs.

### EG-202 — Real-agent compatibility tests

- **Priority:** P0 · **Work:** Test at least 3 local agent/harness setups for proxy/CA compatibility; document known failures (pinning, ignore-proxy clients).
- **Acceptance:** Compatibility matrix in docs; at least 2 harnesses working end to end.

### EG-203 — Retention and feedback

- **Priority:** P0 · **Work:** Measure weekly active, 30-day retention, blocked incidents, setup failures; collect testimonials privately.
- **Acceptance:** ≥ 15 weekly active users and ≥ 5 retained at 30 days, or clear reasons why not.

### EG-204 — Go/no-go for Phase 3

- **Priority:** P0 · **Work:** Decide whether to keep as open source, pursue paid tiers, or archive.
- **Acceptance:** Written decision; do not hire or build enterprise features without paid pull.

## Phase 3 — Decide and package

### EG-301 — Open-source launch

- **Priority:** P0 · **Work:** Public repo, README, threat model, demo, contribution guide.
- **Acceptance:** Public artifact; 200 installs in first 90 days target; no misleading security claims.

### EG-302 — Pro/team offering (only if demand)

- **Priority:** P1 · **Work:** Paid extras validated in interviews (e.g., encrypted history, multiple policies, team policy templates); simple checkout.
- **Acceptance:** At least 5 paying users or 1 small-team plan.

### EG-303 — OS-level enforcement study

- **Priority:** P2 · **Work:** Design spike for opt-in Windows Filtering Platform / Linux network namespace integration. Do not ship without a threat model.
- **Acceptance:** Design doc with limitations; explicit decision on whether to build.

## Post-MVP backlog

- EG-401 credential injection (if deferred).
- EG-402 interactive approvals/TUI.
- EG-403 macOS support.
- EG-404 integration with agent harness launchers.
- EG-405 spend estimates from provider pricing tables.
- EG-406 optional team sync/policy sharing.
- EG-407 TLS interoperability with post-quantum hybrid key exchange: keep the proxy on Go `crypto/tls` defaults (do not pin TLS 1.2, cipher suites or curve preferences), add a compatibility test where a client negotiates a hybrid group such as X25519MLKEM768 through the proxy, and check that neither proxy leg downgrades the handshake. Keep classical per-session CAs; PQC certificates and custom ML-KEM code are out of scope. Audit logging stays metadata-only, so there is no harvest-now-decrypt-later store to re-encrypt.

## Definition of done

- Tests include fake-secret leakage checks and policy decision tables.
- No real secrets in fixtures, logs or docs. No telemetry.
- `go test -race ./...`, `go vet ./...`, `gofmt -l .` clean.
- New behavior documented; policy schema/examples updated if changed.
- Threat model/limitations updated; no stronger security claim than implemented.

## Kill criteria

- Probe: fewer than 5 installs, fewer than 2 retained after 2 weeks, or no paid signal → archive.
- Beta: users like the idea but do not run it weekly, or free built-in/platform tools cover the need → archive/open-source only, no paid product.
- If supporting Windows/WSL2 compatibility dominates and no cross-platform path exists → reassess scope.

