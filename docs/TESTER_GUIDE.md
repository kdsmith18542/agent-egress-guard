# Tester guide

This guide takes you from a fresh clone to running your own command-line agent behind Agent Egress Guard.

**Before you start:** this is a prototype, and it is not a sandbox. It checks only programs that use the proxy settings it gives them. Don't rely on it to contain software you don't trust.

## 1. Build

You need [Go](https://go.dev/dl/) 1.24 or newer and Git. There are no other dependencies.

```sh
git clone https://github.com/kdsmith18542/agent-egress-guard.git
cd agent-egress-guard
go build -o bin/ ./cmd/...
```

The commands below are for Linux, macOS and WSL2. In Windows PowerShell, write `.\bin\egressguard.exe` for `bin/egressguard`, `.\bin\fakeagent.exe` for `bin/fakeagent` and `curl.exe` for `curl`.

| Platform | Status |
|---|---|
| Linux (amd64, arm64), macOS (Intel), Windows (amd64) | Tests and demos run in CI |
| WSL2, macOS (Apple silicon) | Not tested |

Use a WSL2 build for tools inside WSL2, and a Windows build for Windows tools.

## 2. Run the demos

```sh
bin/egressguard run --policy demos/demo.policy.json -- bin/fakeagent secret
bin/egressguard run --policy demos/demo.policy.json -- bin/fakeagent loop
```

Each should end with `RESULT: the guard behaved as expected`. The demos use a fake key and never leave your machine.

## 3. Try a real tool

[`examples/coding-agent.policy.json`](../examples/coding-agent.policy.json) is a starter policy. It allows common model APIs, GitHub, and the npm, Python and Go package registries over HTTPS. Everything else is denied.

```sh
bin/egressguard run --policy examples/coding-agent.policy.json -- curl -sS -I https://github.com
bin/egressguard run --policy examples/coding-agent.policy.json -- curl -sS -I https://example.com
```

The first prints GitHub's response headers. The second fails with a 403 from the proxy, because `example.com` is not in the policy.

## 4. Run your agent

Copy the starter policy, remove the services you don't use, and check the file:

```sh
cp examples/coding-agent.policy.json my.policy.json
bin/egressguard policy validate my.policy.json
```

Then put your agent's usual command after `--`:

```sh
bin/egressguard run --policy my.policy.json -- your-agent
```

**Check that the agent really goes through the guard.** Use it for a moment, exit, and open the log. If the log has no line for the agent's model API, the agent is bypassing the proxy and nothing it does is checked.

- **Node.js tools** ignore proxy settings unless they support them on their own. With Node.js 22.21 or newer, or 24.5 or newer, set `NODE_USE_ENV_PROXY=1` before you start the guard.
- **Local servers** go through the guard too, so the starter policy denies `localhost` and `127.0.0.1`. To allow one, add a rule for the host and port that you use:

  ```json
  {
    "id": "local-dev-server",
    "host": "localhost",
    "ports": [3000],
    "action": "allow"
  }
  ```

- **Sign in to your agent first**, without the guard, if its sign-in needs hosts that are not in the policy.
- **Ctrl-C ends the whole session.** On Linux and macOS the command has five seconds to finish. On Windows it is stopped at once.

If something you need is denied, find the host in the log and add a rule for it.

## 5. Read the log

The path of the log is printed when a session starts. Logs are in:

| System | Folder |
|---|---|
| Linux, WSL2 | `~/.cache/agent-egress-guard/sessions` |
| macOS | `~/Library/Caches/agent-egress-guard/sessions` |
| Windows | `%LocalAppData%\agent-egress-guard\sessions` |

On Linux, `XDG_CACHE_HOME` changes the folder if it is set. Use `--log FILE` to write somewhere else.

Each line is one decision:

```json
{"time":"2027-01-01T12:00:00Z","session":"bfaf90ccb1b1baab","kind":"connect","method":"CONNECT","host":"example.com","port":443,"decision":"deny","rule":"default","reason":"no destination rule matches","status":403,"uninspected":true}
```

| `decision` | Meaning |
|---|---|
| `allow` | Forwarded |
| `deny` | The destination is not allowed |
| `secret` | A secret pattern matched, or the body could not be scanned |
| `limit` | A request cap or the loop check stopped it |
| `error` | The request was malformed or the destination could not be reached |

An allowed HTTPS connection is logged when it closes, not when it opens.

The log never holds request bodies, header values or query strings. It does hold host names and plain-HTTP paths, so read it before you share it.

## What is not protected

- Programs that ignore the proxy settings, and anything that is not HTTP or HTTPS
- The contents of HTTPS requests, including secrets sent to an allowed host
- Data sent to a host you allowed. If GitHub is allowed, an agent can upload to any GitHub repository it has access to
- Your files, and your keys on disk or in the environment

The guard cannot run behind another proxy, such as a company proxy. The [threat model](THREAT_MODEL.md) has the full list.

## Remove it

Delete the `agent-egress-guard` folder you cloned and the `agent-egress-guard` folder that holds `sessions` in the table above. Also delete any file you named with `--log`. The guard changes no system settings and installs no certificates or services.

## Send feedback

[Open an issue](https://github.com/kdsmith18542/agent-egress-guard/issues) with:

- your system, and the agent or tool and its version
- what you expected and what happened
- the log lines that matter, with anything private removed
- whether you would keep using it, and why

Issues are public, so never include real keys. Report a security problem [privately](../SECURITY.md) instead.
