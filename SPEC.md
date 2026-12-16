# Agent Egress Guard — Product Specification

| Field | Value |
|---|---|
| Working name | Agent Egress Guard / EgressGuard (placeholder; trademark/domain check pending) |
| Version | 0.1.0 |
| Date | 2026-12-15 |
| Stage | Watchlist; one-week probe before any commitment |
| Working implementation language | Go (per original brief; a starting assumption, not the reason for the idea) |
| Primary user | Individual developer or small team running local coding/automation/browser agents on Windows/WSL2 or Linux |
| Primary buyer | The developer personally, or a small-team lead; later a lightweight Team plan |
| MVP target | One-week prototype, then 4–6 week MVP only if the probe passes |
| Validation gate | 15 interviews + prototype; 5 installs, 2 retained after 2 weeks, 1 paid signal |
| Related docs | [README](README.md) · [ROADMAP](ROADMAP.md) · [RESEARCH](RESEARCH.md) · [schema](schemas/egress-policy.schema.json) |

## 0. Summary

Agent Egress Guard is a local tool that makes an agent's outbound network behavior explicit and controllable. The user launches an agent through the wrapper (`egressguard run --policy coding-agent -- <agent command>`); the wrapper starts a per-session loopback HTTP(S) proxy, points common proxy/CA environment variables at it, and enforces a policy: destination allow/deny/ask, per-minute and per-session request caps, spend guardrails, loop detection, outbound secret redaction, and optional credential injection from the OS keychain.

**Positioning:** local-first, zero-enterprise-setup, cross-harness, deterministic enforcement for agents the user launches. It is a **cooperative** guard in the first release, not a hard security boundary against a malicious local process. The roadmap discusses OS-level enforcement separately.

## 1. Problem and evidence

- **Credentials are the exposed surface.** Infisical's Agent Vault write-up describes agents as non-deterministic and injectable; once an agent has credentials it can be induced to leak them. Its answer is to keep credentials away from the agent by brokering access through a proxy. OpenAI's Hugging Face incident showed agents chaining unintended access and shared infrastructure into real damage. See [RESEARCH.md](RESEARCH.md).
- **Runaway spend and loops are practical developer pain.** Local coding/browser agents make many API and tool calls; a retry loop or open-ended task can burn a budget or hammer a third-party service. Cloud vendor and platform sandboxes are adding controls, but they are tied to their platforms; many local agents still run directly on a developer machine with credentials in `.env`, shell history and files.
- **Existing options are either enterprise/platform-bundled or require infrastructure.** Infisical Agent Vault is open source and now a product; Anthropic, Vercel, Cloudflare and Browser Use describe credential-brokering/egress controls; Cloudflare Sandboxes are GA. A local, zero-cloud, cross-harness guard with clear UX remains a narrower opportunity, but this is a crowded category and the burden of proof is high.
- **Trust is the bottleneck.** A local MITM proxy requires a CA certificate and changes network settings; developers will not use it if setup is intrusive, if it breaks tools, or if it gives a false sense of security. Design for least surprise and explicit limitations.

## 2. Users, buyers and design partners

### Primary user

An individual developer running an agent harness locally on Windows 11 (native or WSL2) or Linux, using credentials for model APIs, GitHub, cloud services or internal tools. They want a simple, auditable policy without standing up an enterprise security platform.

### Primary buyer

The developer (open-source/prosumer tier) or a small-team engineering lead. Enterprise fleet deployment is explicitly out of scope until a local product has demonstrated pull.

### First design partners

5–8 developers who use local agents daily and have experienced a loop, surprising outbound request or credential exposure; 2 agent-harness maintainers who can advise on proxy/CA compatibility.

## 3. Jobs to be done

When I let an agent run on my machine, I want to define which external services it can contact, so a prompt injection or bug cannot quietly send my keys or data to an unknown host.

When an agent runs for a long time, I want deterministic caps and a kill switch, so a loop cannot drain my API budget or hammer a third-party service.

When something goes wrong, I want a clear local record of what the agent attempted, what was blocked, and what was allowed, without that log becoming a new secret store.

## 4. Product principles and non-goals

### Principles

1. **Local-first, zero-cloud by default.** No account, no control plane, no telemetry required. Everything needed to enforce policy runs on the machine.
2. **Deterministic, explainable rules.** No AI guesses about whether a request is malicious. An outcome is allowed, denied, asks for approval, or fails closed with a reason.
3. **Least exposure.** Prefer keeping secrets out of the agent process; redaction is a safety net, not the primary control.
4. **Honest boundary.** In the first release, enforce only for agents started through the wrapper that honor standard proxy/CA settings. Say this clearly. Do not call it a sandbox or a defense against a determined malicious process.
5. **Low-friction setup and clean teardown.** Per-session CA, no permanent system trust changes by default, explicit scope, easy uninstall.
6. **Local privacy.** Logs are local, redacted, bounded and easy to delete.

### Non-goals (MVP)

- Enterprise fleet policy, SSO, cloud credential vault, hosted dashboard.
- Defense against an adversarial local process or root-level malware.
- Content/prompt-injection moderation or model-level guardrails.
- Full DLP for arbitrary binary protocols, QUIC/HTTP3, or pinning clients.
- Blocking agent access to local files or clipboard (a different control).
- Cross-platform parity beyond Windows 11/WSL2 and Linux in v1.

## 5. Workflow

```text
egressguard run --policy coding-agent -- <agent command> [args...]
                    │
                    ├─ create per-session loopback proxy (random port + auth token)
                    ├─ create ephemeral session CA (in-memory/private store)
                    ├─ launch agent with proxy + CA env vars; scrub explicit secrets
                    ├─ enforce policy per request:
                    │    destination allow/deny/ask • rate/retry/loop caps
                    │    budget guard • redact/block outbound secrets
                    │    optional credential injection at the proxy
                    ├─ stream decisions to local audit log
                    └─ kill switch / budget exhaustion stops the session
```

## 6. Functional requirements

| ID | Priority | Requirement | Acceptance criteria |
|---|---|---|---|
| FR-01 | P0 | `run` wrapper starts a local loopback HTTP(S) proxy, creates a per-session CA/leaf cert, sets proxy and CA environment variables for the child, and runs only the specified command. | Child process inherits proxy/CA vars; proxy binds only to 127.0.0.1; child exit propagates; session resources are cleaned up. |
| FR-02 | P0 | Enforce destination policy: hostname/port allow, deny or ask; a configurable default action. | Requests to allowlisted hosts proceed; denied hosts get a clear non-200 proxy error; unknown hosts follow `ask`/deny policy; no bypass via direct CONNECT to denied host. |
| FR-03 | P0 | Per-session deterministic limits: requests/minute, concurrent requests, total requests, retries per request, and loop detection (repeated request fingerprint within a window). | Past a limit, requests are rejected deterministically with a reason and the agent sees a clear error; loop detection trips once and records the fingerprint. |
| FR-04 | P0 | Outbound secret redaction/blocking on headers, URL query and text/JSON bodies for a configurable pattern set. | Fake secrets placed in a fixture never leave the proxy; matched requests are blocked or redacted per policy and logged without the secret value. |
| FR-05 | P0 | Local audit log recording timestamp, session id, destination host/port, action, rule, request method/path, outcome and bytes in/out; no body by default. | Log works offline; default omits bodies and sensitive headers; records are queryable by session and outcome; retention configurable. |
| FR-06 | P0 | Budget guardrails (request count and optional estimated spend per host/session); a hard kill switch/`stop` when a limit is reached. | Exceeding budget terminates or pauses the session per policy; user receives a clear message; no further API calls from that session. |
| FR-07 | P1 | Credential injection from OS keychain for supported APIs: agent gets a placeholder or no token; the proxy adds the real Authorization/header only to allowed destination(s). | The real secret never appears in the agent environment, process command line or audit log; requests to other hosts never receive the credential. |
| FR-08 | P1 | Interactive approval prompts (terminal/TUI) for `ask` decisions with session-scoped remember option. | Approval is explicit; denial returns a clear reason to the agent; remembered decisions are scoped to the session and visible in logs. |
| FR-09 | P1 | Policy presets for common local workflows (coding-agent, browser-research agent, package-manager-enabled agent) with safe defaults. | Each preset has documented allowed domains/capabilities; user can inspect and edit; presets never include real credentials. |
| FR-10 | P1 | `egressguard review` shows sessions, blocked requests, top destinations and limit trips; export redacted JSONL/CSV. | User can answer “what did my agent try to reach?” without reading raw logs. |
| FR-11 | P2 | OS-level enforcement mode (firewall/network namespace integration) for supported platforms. | Explicitly separate mode; threat model and limitations documented; does not weaken the cooperative default. |
| FR-12 | P2 | macOS support. | Same policy semantics; CA trust integration if applicable; documented differences. |

## 7. Policy contract

See [schemas/egress-policy.schema.json](schemas/egress-policy.schema.json) and [examples/egress-policy.example.json](examples/egress-policy.example.json).

Policy domains:

- **Destinations:** host patterns, ports, scheme, action (`allow`, `deny`, `ask`), optional per-destination credentials.
- **Default action:** deny by default is recommended; `ask` is a convenience mode for interactive local use.
- **Limits:** per-minute requests, concurrency, total requests, retries, loop window/threshold, optional spend cap.
- **Redaction:** named regex patterns, action (redact/block), headers to redact, optional body scanning.
- **Credentials:** references to OS keychain entries and the destination/header they may be injected into; **never** literal secrets in the policy file.
- **Approvals:** first-time destination behavior; interactive remember scope.
- **Audit:** enabled, body logging mode (`none`, `redacted`, `full` — default `none`), retention days.

## 8. Architecture (working design)

```text
cmd/egressguard             CLI: run, review, policy validate, doctor
internal/proxy              loopback HTTP/CONNECT proxy + per-session TLS MITM
internal/policy             schema, matching, limits and decisions
internal/ratelimit          RPS/concurrency/total/retry caps
internal/loopdetect         request fingerprinting + windowed repeat detection
internal/redact             header/query/body pattern engine
internal/credentials        OS keychain adapter, credential injection scopes
internal/audit              local encrypted/redacted log, retention, review/export
internal/launcher           child process env setup, CA provisioning, cleanup
internal/ui                 CLI/TUI approvals and status
schemas/                    policy schema; audit event shape (docs)
examples/                   example policies
```

- **Language:** Go. Use `crypto/tls`, `crypto/x509`, `net/http` and a proven proxy/MITM implementation pattern rather than inventing TLS handling. Keep certificate handling auditable. Stay on Go's TLS defaults rather than pinning TLS versions, cipher suites or curve preferences so clients and upstreams that negotiate post-quantum hybrid key exchange (for example X25519MLKEM768) continue to work on both proxy legs; keep the per-session CA classical for now.
- **Per-session trust:** generate a session CA and leaf certs in memory; pass CA paths to the child via env vars where supported (SSL_CERT_FILE, NODE_EXTRA_CA_CERTS, REQUESTS_CA_BUNDLE, etc.). Installing into system stores should be opt-in with clear warnings and clean removal; prefer per-process env.
- **Platforms:** Windows 11 native/PowerShell and WSL2 first for the prototype, because many local agent users on Windows lack Unix-style tools; Linux for CI. macOS later. Child process handling differs per Windows/WSL boundary; document which environment the wrapper runs in.
- **Secrets:** OS keychain via a Go keychain library; never write plaintext credentials to policy files, logs, or command line. Do not persist proxy bodies by default.
- **What is enforced:** HTTP/HTTPS via the proxy. Non-HTTP protocols, direct sockets, binaries that ignore proxy env, and pinned TLS clients are not enforced in cooperative mode. The tool should make this limitation obvious in `doctor` and reports.

## 9. Security, privacy and safety

- **Cooperative mode is not a sandbox.** An agent with arbitrary code execution can unset env vars, bypass the proxy or open raw sockets. Do not claim to prevent a determined malicious process. OS-level enforcement is a separate, later feature.
- **TLS interception risks.** Per-session CA/private key must be protected; never reuse a persistent CA silently; warn about certificate-pinning failures and allow per-host bypass? A bypass that weakens security must be explicit and logged. Default to fail-closed on TLS errors.
- **Approval fatigue.** Auto-allowing every `ask` defeats the purpose. Add per-session/per-destination limits and surface repeated prompts; provide sensible starter allowlists.
- **Logs are sensitive.** No request/response bodies by default; redact Authorization/Cookie/API-key headers; local-only; user-controlled retention; explicit delete command. No telemetry.
- **Secret handling.** Fake secrets for tests only; tests must assert secrets never appear in logs, prompts, error messages or output artifacts. Prefer credential injection; regex redaction is best-effort.
- **Policy file is not a secret store.** Reject literal credentials in policy files (or require a keychain reference). 
- **Child process and wrapper integrity.** The wrapper cannot protect itself from a malicious binary already running as the user; state threat model in docs.

## 10. MVP scope

**One-week probe (before committing):**

- CLI wrapper with a local HTTP proxy, allow/deny for a handful of hosts, one RPS cap, one body regex redaction, and local JSONL log.
- Demo with a fake agent script making allowed/denied/oversized requests; no TLS MITM required to test the idea if CONNECT allowlisting is enough for the probe.
- 15 developer interviews and 5 installs.

**Full MVP only if the probe passes (4–6 weeks):**

- Windows 11 (native/WSL2) and Linux CLI; `run`, `review`, `doctor`, `policy validate`.
- HTTPS MITM with per-session CA passed via environment variables; HTTP and CONNECT destination policy.
- Destinations allow/deny/ask, RPS/concurrency/total/retry limits, loop detection, budget kill switch.
- Header/query/body regex redaction/blocking for HTTP(S) text/JSON; local redacted audit log and review command.
- A policy file with schema/example and 3 presets.
- Fake-agent fixtures and an integration test against a local test server.

**Out of scope for MVP:** credential injection (P1, unless the probe demands it), interactive approvals beyond a simple prompt, macOS, OS firewall enforcement, team dashboards, browser-specific integration, non-HTTP protocols.

## 11. Metrics and validation gate

### One-week probe gate

- 15 interviews with developers using local agents, 2 harness maintainers.
- At least 5 developers install and run the prototype.
- At least 2 are still using it after 2 weeks.
- At least 1 paid signal (even a small Pro subscription or invoice) or a written intent to pay.
- At least 3 interviewees describe a real leak, loop, or unwanted outbound call they experienced.

If the probe fails: archive this workspace or keep only as an open-source utility. Do not invest 4–6 weeks in the full MVP.

### After MVP

- ≥ 200 installs via package managers/GitHub in first 90 days.
- ≥ 15 weekly active users; ≥ 5 retained after 30 days.
- Median setup time under 5 minutes for a coding-agent preset.
- At least 1 real blocked leak/runaway loop reported by a user (privacy-preserving testimonial).
- At least 5 paying users or 1 small-team plan.

## 12. Pricing and packaging (hypotheses)

| Tier | Price (hypothesis) | Contents |
|---|---|---|
| Open source | Free | CLI, core proxy/enforcement, local audit, presets |
| Pro | ~$8–$15/month | Team-free extras such as multiple policies, encrypted history, export packs, priority support |
| Small team | ~$6–$10/user/month | Shared policy templates (no fleet control plane required), centralized backup of policies, onboarding |
| Enterprise | Later | Only if a real buyer asks; not part of the initial plan |

Individual developers are price-sensitive. The product must be genuinely useful as an open-source utility before monetization is credible.

## 13. Go-to-market and distribution

- Open-source CLI; installers for Windows (winget/Scoop), WSL/Ubuntu, Homebrew later; GitHub Releases.
- Launch demos: “What a coding agent tried to send while I wasn't looking”; “I gave an agent a fake key and watched the proxy stop it”; “How much did my agent spend in one runaway loop?”
- Developer communities and agent-harness communities; direct outreach to 5–10 agent/tool maintainers for compatibility and feedback.
- Compare honestly with Infisical Agent Vault, built-in harness sandboxes, and platform proxies. If integrating with one of them is more valuable than competing, pursue integration.

## 14. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Crowded market (Infisical, platform sandboxes, cloud proxies) | Narrow to local-first, cross-harness, developer UX; do not claim enterprise-grade protection; test fast and kill if no pull. |
| “Cooperative” enforcement is bypassable and may create false confidence | State the boundary prominently; `doctor` shows what is enforced; no “sandbox” language; OS enforcement only as a separate future mode. |
| TLS/CA setup breaks tools or scares users | Per-session CA, minimal trust changes, clear errors, per-process env; test common clients; document pinning incompatibility. |
| False positives from redaction/loop detection break legitimate workflows | Allow per-session overrides/approvals; pattern sets configurable; never block by default without a clear reason; log decisions. |
| Secrets accidentally stored in logs | No bodies by default; header redaction; tests with fake keys; keychain-only credential storage. |
| Low willingness to pay | Validate with paid signal in probe; keep the core open source and useful; team features only after user demand. |
| Platform gets built into operating systems/agent harnesses | Focus on cross-harness/local-first; be ready to become a policy/audit layer for those platforms or integrate. |
| Windows/WSL process and network complexity | Make Windows 11 + WSL2 a first-class test target; start with cooperative env proxy; don't promise system-wide coverage. |

## 15. Open questions

1. Do developers actually feel the egress risk enough to install a proxy, or do they rely on the harness's own sandbox? Which harnesses have gaps?
2. Is TLS MITM acceptable to this audience, or is CONNECT allowlisting without interception enough for the first version?
3. Which secret-injection use cases matter most (OpenAI/Anthropic API keys, GitHub tokens, cloud credentials)?
4. Which budget unit is meaningful: request count, estimated dollars, or token usage? How do we avoid surprising blocks?
5. What is the smallest policy that feels useful rather than bureaucratic?
6. Can a cooperative wrapper become a hard boundary through an opt-in OS firewall integration without exploding scope?
7. Is the right buyer the individual developer, a small team, or an agent harness vendor embedding the tool?

## 16. References

See [RESEARCH.md](RESEARCH.md). Broader context in [the research brief](../../ai-cyber-go-opportunity-brief.md), especially Section 9.

