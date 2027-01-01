// Package launcher starts the proxy, runs the agent command with proxy
// settings pointed at it, and tears everything down when the command exits.
package launcher

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/kdsmith18542/agent-egress-guard/internal/audit"
	"github.com/kdsmith18542/agent-egress-guard/internal/policy"
	"github.com/kdsmith18542/agent-egress-guard/internal/proxy"
)

// Options for Run.
type Options struct {
	Policy *policy.Policy
	// LogPath overrides the default log file. Empty uses DefaultLogDir.
	LogPath string
	Args    []string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer

	// openLog overrides audit.Open for tests.
	openLog func(string) (*audit.Log, error)
}

// proxyVars are set to the guard's URL in the child environment. Existing
// values, in any letter case, are removed first, as are NO_PROXY values, so
// the child cannot be steered around the guard by an inherited setting.
var proxyVars = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}

// DefaultLogDir is where session logs go when no path is given: the user's
// cache directory, outside any project the agent works in.
func DefaultLogDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "agent-egress-guard", "sessions"), nil
}

// Run starts a session and returns the child's exit code.
func Run(ctx context.Context, o Options) (int, error) {
	if len(o.Args) == 0 {
		return 2, errors.New("no command given; usage: egressguard run --policy FILE -- COMMAND [ARGS...]")
	}
	session, err := randomHex(8)
	if err != nil {
		return 1, err
	}
	token, err := randomHex(16)
	if err != nil {
		return 1, err
	}

	var log *audit.Log
	logPath := ""
	if o.Policy.AuditEnabled() {
		logPath = o.LogPath
		if logPath == "" {
			dir, err := DefaultLogDir()
			if err != nil {
				return 1, fmt.Errorf("find log directory: %w", err)
			}
			pruneOld(dir, o.Policy.Audit.RetentionDays, time.Now())
			logPath = filepath.Join(dir, time.Now().UTC().Format("20060102T150405Z")+"-"+session+".jsonl")
		}
		openLog := audit.Open
		if o.openLog != nil {
			openLog = o.openLog
		}
		if log, err = openLog(logPath); err != nil {
			return 1, fmt.Errorf("open log: %w", err)
		}
	}
	defer func() {
		if err := log.Close(); err != nil {
			fmt.Fprintf(o.Stderr, "egressguard: warning: session log could not be written: %v\n", err)
		}
	}()

	srv, err := proxy.Start(proxy.Options{Policy: o.Policy, Session: session, Token: token, Log: log})
	if err != nil {
		return 1, fmt.Errorf("start proxy: %w", err)
	}
	defer func() { _ = srv.Close() }()

	fmt.Fprintf(o.Stderr, "egressguard: session %s, policy %q, proxy on %s\n", session, o.Policy.PolicyID, srv.Addr())
	fmt.Fprintln(o.Stderr, "egressguard: cooperative mode: only traffic that uses the proxy settings is checked; HTTPS is checked by host and port only. Run 'egressguard doctor' for details.")
	if logPath != "" {
		fmt.Fprintf(o.Stderr, "egressguard: log %s\n", logPath)
	}

	cmd := exec.CommandContext(ctx, o.Args[0], o.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = o.Stdin, o.Stdout, o.Stderr
	cmd.Env = ChildEnv(os.Environ(), srv.URL().String(), session)
	cmd.Cancel = func() error {
		if runtime.GOOS != "windows" {
			if err := cmd.Process.Signal(os.Interrupt); err == nil {
				return nil
			}
		}
		return cmd.Process.Kill()
	}
	cmd.WaitDelay = 5 * time.Second

	err = cmd.Run()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if code := exitErr.ExitCode(); code >= 0 {
			return code, nil
		}
		return 130, nil // ended by a signal
	}
	return 127, fmt.Errorf("start command: %w", err)
}

// ChildEnv returns env with proxy settings pointed at proxyURL.
func ChildEnv(env []string, proxyURL, session string) []string {
	drop := map[string]bool{"NO_PROXY": true, "EGRESSGUARD_SESSION": true}
	for _, v := range proxyVars {
		drop[strings.ToUpper(v)] = true
	}
	out := make([]string, 0, len(env)+len(proxyVars)+1)
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if drop[strings.ToUpper(name)] {
			continue
		}
		out = append(out, kv)
	}
	for _, v := range proxyVars {
		out = append(out, v+"="+proxyURL)
	}
	return append(out, "EGRESSGUARD_SESSION="+session)
}

// pruneOld deletes this tool's session logs older than days. Errors are
// ignored: a log that cannot be removed is not worth failing a session over.
func pruneOld(dir string, days int, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil || days < 1 {
		return
	}
	cutoff := now.Add(-time.Duration(days) * 24 * time.Hour)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		info, err := e.Info()
		if err == nil && info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
