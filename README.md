# Agent Egress Guard — Workspace

[![CI](https://github.com/kdsmith18542/agent-egress-guard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kdsmith18542/agent-egress-guard/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/kdsmith18542/agent-egress-guard)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/kdsmith18542/agent-egress-guard)](go.mod)

**Working title:** Agent Egress Guard / EgressGuard (placeholder) · **Status:** Watchlist; time-boxed validation required before commitment · **Updated:** 2026-12-15

> A local, deterministic egress guard for AI agents. “Little Snitch for agents,” narrowed to the local-first gap that enterprise credential brokers and cloud sandboxes do not serve.

Agent Egress Guard wraps a locally launched agent process, sends its outbound HTTP(S) through a loopback proxy, and enforces deterministic policy: which hosts it may reach, how often, how much it may spend, and what secrets must never leave. It can redact/block sensitive outbound data and, where the agent has a usable API key, keep the credential in the OS keychain and inject it at the proxy instead of exposing it in the agent's environment.

## Why this workspace exists

AI agents hold credentials, call paid APIs and are exposed to prompt injection. A local coding or browser agent can leak secrets, loop on paid endpoints, or make unintended outbound requests. Enterprise vendor offerings and cloud agent sandboxes are real and maturing quickly — Infisical's open-source Agent Vault became a product, Cloudflare Sandboxes are GA, and Anthropic/Vercel/Cloudflare describe credential-brokering designs. This idea was ranked **4th of 7** in the standalone screen and is on a watchlist, not the recommended first build: the category is real but crowded, and only a sharply focused local-first/cross-harness product has a plausible gap.

## Current state

- Idea screen: **rank 4 of 7** (standalone merit; see the [research brief](../../ai-cyber-go-opportunity-brief.md), Section 9).
- Customer validation: not started.
- Code: probe prototype and demos only (EG-002, EG-003); see [PROTOTYPE.md](PROTOTYPE.md). Not the MVP.
- Commitment rule: **do not build the full product** unless the 1-week probe in [ROADMAP.md](ROADMAP.md) produces strong pull.

## Read in this order

1. [SPEC.md](SPEC.md) — problem, users, scope, requirements, architecture, MVP, metrics, pricing, risks.
2. [ROADMAP.md](ROADMAP.md) — the one-week probe, milestones, tickets and kill gates.
3. [RESEARCH.md](RESEARCH.md) — market evidence and open hypotheses.
4. [AGENTS.md](AGENTS.md) — instructions and non-negotiables for coding/research agents.
5. [PROTOTYPE.md](PROTOTYPE.md) — the probe prototype: how to build it, what it enforces and what it does not, and the two demos.
6. [schemas/egress-policy.schema.json](schemas/egress-policy.schema.json) and [examples/egress-policy.example.json](examples/egress-policy.example.json).

## Documentation

- [Development](docs/development.md) — build, tests, CI matrix and platform status
- [Prototype](PROTOTYPE.md) — probe build, enforcement and demos
- [Threat model](docs/THREAT_MODEL.md) — what the cooperative proxy does and does not enforce
- [Security policy](SECURITY.md) — reporting and scope
- [Changelog](CHANGELOG.md) — probe state and known limitations

## First action

Do a one-week probe: 15 developer interviews, a tiny cooperative proxy prototype, and 5 installs. If developers do not use it after two weeks or no one will pay, archive the workspace. The gate is in [ROADMAP.md](ROADMAP.md#phase-0--one-week-probe).

