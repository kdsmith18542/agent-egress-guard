// Command egressguard is the probe prototype of Agent Egress Guard: it runs
// an agent command behind a loopback proxy that enforces an egress policy.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/kdsmith18542/agent-egress-guard/internal/launcher"
	"github.com/kdsmith18542/agent-egress-guard/internal/policy"
)

const version = "0.0.1-probe"

const usage = `egressguard (probe prototype) - run an agent behind a local egress policy

Usage:
  egressguard run --policy FILE [--log FILE] -- COMMAND [ARGS...]
  egressguard policy validate FILE
  egressguard doctor
  egressguard version
`

const doctorText = `What this prototype enforces (cooperative mode):

  Enforced, for programs started with 'egressguard run' that honor
  HTTP_PROXY / HTTPS_PROXY:
    - destination allow / deny by host, port and scheme; unknown hosts get
      the policy's default_action; "ask" is treated as deny (no prompts yet)
    - plain HTTP: secret patterns checked in the URL, headers and (with
      body_scan) the body; block or redact per pattern
    - requests per minute and total requests per session
    - loop detection for repeated identical plain-HTTP requests
    - HTTPS (CONNECT): host and port only; the encrypted contents are not
      inspected, and the host name is checked against block patterns
    - local JSONL log of decisions: metadata only, no bodies, no header
      values, no query strings

  Not enforced:
    - programs that ignore proxy settings, open raw sockets, or unset the
      environment variables; this is not a sandbox and does not stop a
      malicious local process
    - non-HTTP protocols, QUIC/HTTP3, and anything inside HTTPS tunnels
    - max_concurrent_requests, max_retries_per_request, max_spend_usd,
      redaction.headers, audit.body_mode, credential injection and approval
      prompts (parsed but not applied)

  Notes:
    - the proxy listens on 127.0.0.1 only and needs a per-session token
    - the proxy does not chain to another proxy, so it will not work behind
      a corporate proxy yet
    - Node.js programs use the proxy only if they support it themselves or
      NODE_USE_ENV_PROXY=1 is set
    - Ctrl-C ends the session, not just the current operation
    - Go programs skip proxies for localhost and 127.0.0.1 targets by design
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "run":
		return cmdRun(args[1:], stdin, stdout, stderr)
	case "policy":
		if len(args) != 3 || args[1] != "validate" {
			fmt.Fprint(stderr, usage)
			return 2
		}
		p, err := policy.Load(args[2])
		if err != nil {
			fmt.Fprintf(stderr, "egressguard: policy is invalid:\n%v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "policy %q is valid (%d destinations, default %s)\n", p.PolicyID, len(p.Destinations), p.DefaultAction)
		return 0
	case "doctor":
		fmt.Fprint(stdout, doctorText)
		if dir, err := launcher.DefaultLogDir(); err == nil {
			fmt.Fprintf(stdout, "    - session logs go to %s unless --log is given\n", dir)
		}
		return 0
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "egressguard: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func cmdRun(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "", "policy file (required)")
	logPath := fs.String("log", "", "session log file (default: user cache directory)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *policyPath == "" {
		fmt.Fprintln(stderr, "egressguard: --policy is required")
		return 2
	}
	p, err := policy.Load(*policyPath)
	if err != nil {
		// Fail closed: no policy, no agent.
		fmt.Fprintf(stderr, "egressguard: policy is invalid, not starting:\n%v\n", err)
		return 1
	}
	if p.Credentials != nil && p.Credentials.Enabled != nil && *p.Credentials.Enabled {
		fmt.Fprintln(stderr, "egressguard: note: credential injection is not in the prototype; the credentials section is ignored")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code, err := launcher.Run(ctx, launcher.Options{
		Policy: p, LogPath: *logPath, Args: fs.Args(),
		Stdin: stdin, Stdout: stdout, Stderr: stderr,
	})
	if err != nil {
		fmt.Fprintf(stderr, "egressguard: %v\n", err)
	}
	return code
}
