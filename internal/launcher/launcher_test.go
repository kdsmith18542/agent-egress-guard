package launcher

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kdsmith18542/agent-egress-guard/internal/audit"
	"github.com/kdsmith18542/agent-egress-guard/internal/policy"
)

// The test binary doubles as the child "agent" when EG_HELPER is set.
func TestMain(m *testing.M) {
	switch os.Getenv("EG_HELPER") {
	case "":
		os.Exit(m.Run())
	case "env":
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "NO_PROXY", "no_proxy", "EGRESSGUARD_SESSION"} {
			fmt.Printf("%s=%s\n", k, os.Getenv(k))
		}
		os.Exit(0)
	case "exit7":
		os.Exit(7)
	case "sleep":
		fmt.Printf("HTTP_PROXY=%s\n", os.Getenv("HTTP_PROXY"))
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "request":
		pu, err := url.Parse(os.Getenv("HTTP_PROXY"))
		if err != nil {
			os.Exit(2)
		}
		c := &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(pu)},
		}
		resp, err := c.Get("http://blocked.invalid/")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			fmt.Fprintln(os.Stderr, resp.Status)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(3)
}

const pol = `{
  "schema_version": "0.1.0", "policy_id": "policy:launcher-test", "name": "t",
  "default_action": "deny",
  "destinations": [{"id": "local", "host": "127.0.0.1", "action": "allow"}],
  "limits": {"max_requests_per_minute": 10, "max_concurrent_requests": 1, "max_total_requests": 10,
             "max_retries_per_request": 0, "loop_window_seconds": 10, "loop_repeat_threshold": 3},
  "redaction": {"enabled": true, "patterns": [], "headers": []},
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`

func run(t *testing.T, helper string) (int, string, string, string) {
	t.Helper()
	p, err := policy.Parse([]byte(pol))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("EG_HELPER", helper)
	t.Setenv("HTTPS_PROXY", "http://other-proxy.invalid:3128")
	t.Setenv("NO_PROXY", "*")
	logPath := filepath.Join(t.TempDir(), "s.jsonl")
	var out, errb bytes.Buffer
	code, err := Run(context.Background(), Options{
		Policy: p, LogPath: logPath, Args: []string{os.Args[0]},
		Stdout: &out, Stderr: &errb,
	})
	if err != nil {
		t.Fatal(err)
	}
	return code, out.String(), errb.String(), logPath
}

func TestChildGetsProxySettings(t *testing.T) {
	code, out, stderr, logPath := run(t, "env")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	vals := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		k, v, _ := strings.Cut(line, "=")
		vals[k] = v
	}
	u, err := url.Parse(vals["HTTP_PROXY"])
	if err != nil || u.Hostname() != "127.0.0.1" || u.User == nil {
		t.Fatalf("HTTP_PROXY = %q", vals["HTTP_PROXY"])
	}
	for _, k := range []string{"HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"} {
		if vals[k] != vals["HTTP_PROXY"] {
			t.Fatalf("%s = %q, want the guard's proxy (inherited value must be replaced)", k, vals[k])
		}
	}
	if vals["NO_PROXY"] != "" || vals["no_proxy"] != "" {
		t.Fatal("inherited NO_PROXY must be removed")
	}
	if vals["EGRESSGUARD_SESSION"] == "" || !strings.Contains(stderr, vals["EGRESSGUARD_SESSION"]) {
		t.Fatal("session id missing")
	}
	pw, _ := u.User.Password()
	if strings.Contains(stderr, pw) {
		t.Fatal("proxy token printed to stderr")
	}
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("log file not created: %v", err)
	}
	// After Run returns, the proxy must be gone.
	if c, err := net.DialTimeout("tcp", u.Host, time.Second); err == nil {
		c.Close()
		t.Fatal("proxy still listening after the session ended")
	}
}

func TestExitCodePropagates(t *testing.T) {
	if code, _, _, _ := run(t, "exit7"); code != 7 {
		t.Fatalf("exit %d, want 7", code)
	}
}

func TestCancelStopsChildAndProxy(t *testing.T) {
	p, err := policy.Parse([]byte(pol))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("EG_HELPER", "sleep")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pr, pw := io.Pipe()
	defer pr.Close()
	lineCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(pr)
		if sc.Scan() {
			lineCh <- sc.Text()
		}
		for sc.Scan() {
		}
	}()

	logPath := filepath.Join(t.TempDir(), "cancel.jsonl")
	var errb bytes.Buffer
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := Run(ctx, Options{
			Policy: p, LogPath: logPath, Args: []string{os.Args[0]},
			Stdout: pw, Stderr: &errb,
		})
		_ = pw.Close()
		done <- result{code, err}
	}()

	var line string
	select {
	case line = <-lineCh:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("child did not report its environment")
	}
	_, proxyURL, ok := strings.Cut(line, "=")
	if !ok {
		t.Fatalf("unexpected child output %q", line)
	}
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" {
		t.Fatalf("bad proxy URL %q: %v", proxyURL, err)
	}

	cancel()
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("Run returned error: %v", r.err)
		}
		if r.code == 0 {
			t.Fatal("cancelled child exit code = 0")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if c, err := net.DialTimeout("tcp", u.Host, 500*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("proxy still listening after cancel")
	}
}

type failingLogWriter struct{}

func (failingLogWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestLogWriteFailureWarnsWithoutChangingExitCode(t *testing.T) {
	p, err := policy.Parse([]byte(pol))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("EG_HELPER", "request")
	var out, errb bytes.Buffer
	code, err := Run(context.Background(), Options{
		Policy: p, LogPath: filepath.Join(t.TempDir(), "ignored.jsonl"),
		Args: []string{os.Args[0]}, Stdout: &out, Stderr: &errb,
		openLog: func(string) (*audit.Log, error) {
			return audit.New(failingLogWriter{}), nil
		},
	})
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	got := errb.String()
	if !strings.Contains(got, "warning: session log could not be written") || !strings.Contains(got, "disk full") {
		t.Fatalf("missing log write warning in stderr: %q", got)
	}
}

func TestMissingCommand(t *testing.T) {
	p, _ := policy.Parse([]byte(pol))
	if _, err := Run(context.Background(), Options{Policy: p}); err == nil {
		t.Fatal("want error without a command")
	}
	var errb bytes.Buffer
	code, err := Run(context.Background(), Options{Policy: p, LogPath: filepath.Join(t.TempDir(), "x.jsonl"),
		Args: []string{filepath.Join(t.TempDir(), "no-such-binary")}, Stderr: &errb, Stdout: &errb})
	if err == nil || code != 127 {
		t.Fatalf("want 127 and an error, got %d %v", code, err)
	}
}

func TestPruneOld(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "old.jsonl")
	keep := filepath.Join(dir, "new.jsonl")
	other := filepath.Join(dir, "notes.txt")
	for _, f := range []string{old, keep, other} {
		if err := os.WriteFile(f, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-10 * 24 * time.Hour)
	_ = os.Chtimes(old, past, past)
	_ = os.Chtimes(other, past, past)
	pruneOld(dir, 7, time.Now())
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("old log not removed")
	}
	for _, f := range []string{keep, other} {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("%s should be kept", f)
		}
	}
}
