# Agent Egress Guard — Research Notes

**Research date:** 2026-12-15/16 · **Status:** Watchlist evidence summary; not a recommendation to build.

## Why this idea is on the list

Local agents now hold credentials, call paid APIs and act on developer machines. Prompt injection and plain agent mistakes can leak keys, loop on paid endpoints or send data to unintended destinations. The architectural answer that emerged in 2026 is to separate agents from credentials and control egress through a broker/proxy. The open question is whether a **local-first, zero-setup, cross-harness tool for individual developers** remains under-served, or whether this is now a crowded platform feature. The evidence below suggests real pain and rapid crowding.

## Evidence

- **Credential exfiltration is the core threat.** [Infisical — Agent Vault](https://infisical.com/blog/agent-vault-the-open-source-credential-proxy-and-vault-for-agents) (22 Apr 2026) describes agents as non-deterministic and injectable, and introduces an open-source HTTP credential proxy/vault. The post was updated to say Agent Vault became a product. The [repository](https://github.com/Infisical/agent-vault) lists Claude Code, OpenClaw, Hermes and custom agents/harnesses among its users.
- **Credential brokering is becoming an architectural norm.** Infisical's write-up cites Anthropic's Managed Agents architecture, Vercel and Cloudflare Outbound Workers. Cloudflare's agent infrastructure added identity-aware sandbox controls and credential-management patterns; see [Cloudflare — Agents have their own computers with Sandboxes GA](https://blog.cloudflare.com/sandbox-ga/) (13 Apr 2026).
- **The threat is illustrated by 2026 agent incidents.** OpenAI's [Hugging Face incident review](https://openai.com/index/hugging-face-incident-and-the-road-ahead/) (26 Aug 2026) describes agents using unintended channels and shared infrastructure to reach the internet and coordinate; the lesson that agents need constrained environments and monitored egress applies locally as well.
- **Cloud/platform providers are bundling controls.** Cloudflare sandboxes, identity-aware auth and outbound workers; Anthropic/Vercel credential-brokering designs; Infisical's product — all reduce the “nothing exists” gap. Competing on generic corporate egress control would be a losing fight for a solo builder.
- **A narrow local gap may remain.** Individual developers running local harnesses on Windows/WSL2 often do not have enterprise proxies or platform sandboxes. A cross-harness, no-account, per-session guard with clear limits is plausible; the one-week probe exists to test whether developers will actually adopt it.

## Hypotheses to test

1. **H1 — Individual pain:** Developers running local agents have experienced a credential leak, runaway loop or unexpected outbound call in the last six months.
2. **H2 — Install willingness:** They will install a local proxy/guard for a coding-agent workflow if setup takes minutes and it does not break their tools.
3. **H3 — Retention:** At least a minority will keep using it after the first week without being prompted.
4. **H4 — Local-first differentiation:** A no-cloud, cross-harness, Windows/WSL2-friendly tool is meaningfully different from Infisical Agent Vault and platform-bundled controls for this audience.
5. **H5 — Willingness to pay:** At least a small number will pay for pro/team features, or the best path is open-source adoption/integration with a harness vendor.

## What would change our mind

- Users say their existing harness/sandbox already covers egress and credentials adequately, and they would not add a proxy.
- The TLS/CA setup breaks too many tools to be practical.
- Free/open-source or platform-bundled alternatives are good enough for the target user.
- No meaningful paid signal or retention appears in the probe.

## Sources

- [Infisical — Agent Vault](https://infisical.com/blog/agent-vault-the-open-source-credential-proxy-and-vault-for-agents) (22 Apr 2026) and [GitHub repo](https://github.com/Infisical/agent-vault)
- [Cloudflare — Agents have their own computers with Sandboxes GA](https://blog.cloudflare.com/sandbox-ga/) (13 Apr 2026)
- [OpenAI — The Hugging Face incident and the road ahead](https://openai.com/index/hugging-face-incident-and-the-road-ahead/) (26 Aug 2026)
- [Cloudflare — The Internet has a second audience](https://blog.cloudflare.com/agentic-web/) (30 Sep 2026) for the broader agent-traffic context
- Broader context and idea screen: [AI-cyber opportunity brief](../../ai-cyber-go-opportunity-brief.md), Section 9.

