# Agent Egress Guard

[![CI](https://github.com/kdsmith18542/agent-egress-guard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kdsmith18542/agent-egress-guard/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/kdsmith18542/agent-egress-guard?color=blue)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/kdsmith18542/agent-egress-guard)](go.mod)
[![Security Policy](https://img.shields.io/badge/security-policy-blue.svg)](SECURITY.md)

Agent Egress Guard runs an AI agent, or any other command, behind a local proxy and checks where it connects. You decide in a policy file which hosts it may reach and how many requests it may make. Everything runs on your machine: no account, no telemetry.

**Status:** trial prototype, no releases. "Agent Egress Guard" is a working title.

**This is not a sandbox.** It checks only programs that use the proxy settings it gives them. A program that ignores those settings is not stopped. See the [threat model](docs/THREAT_MODEL.md).

## What it does

- Allows or denies destinations by host, port and scheme
- Caps requests per minute and per session
- Stops a plain-HTTP request that repeats in a loop
- Blocks or redacts secrets in plain-HTTP requests, using patterns you set
- Writes a local log of each decision, without request contents

For HTTPS it sees only the host and port. It does not decrypt traffic, so it cannot find a secret inside an HTTPS request.

## Quick start

You need [Go](https://go.dev/dl/) 1.24 or newer and Git.

```sh
git clone https://github.com/kdsmith18542/agent-egress-guard.git
cd agent-egress-guard
go build -o bin/ ./cmd/...
```

Run the two demos. They use a fake key and a fake API on your own machine.

```sh
bin/egressguard run --policy demos/demo.policy.json -- bin/fakeagent secret
bin/egressguard run --policy demos/demo.policy.json -- bin/fakeagent loop
```

On Windows, use `.\bin\egressguard.exe` and `.\bin\fakeagent.exe`.

To use it with a real tool, follow the [tester guide](docs/TESTER_GUIDE.md).

## Documentation

| Document | Contents |
|---|---|
| [Tester guide](docs/TESTER_GUIDE.md) | Install, first run, logs, limits and removal |
| [Prototype reference](PROTOTYPE.md) | Commands, enforcement details and demos |
| [Threat model](docs/THREAT_MODEL.md) | What is enforced and what is not |
| [Security policy](SECURITY.md) | Reporting a vulnerability |
| [Development](docs/development.md) | Code layout, tests and CI |
| [Changelog](CHANGELOG.md) | Changes |
| [Policy schema](schemas/egress-policy.schema.json) | Policy file format |
| [Specification](SPEC.md), [roadmap](ROADMAP.md), [research](RESEARCH.md) | The planned product. Much of it is not built. |

The [roadmap](ROADMAP.md#phase-0--one-week-probe) lists what the trial has to show before the full product is built.

## License

[Apache-2.0](LICENSE)
