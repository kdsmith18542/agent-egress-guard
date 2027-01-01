package launcher

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

var childEnvProxyNames = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
	"http_proxy", "https_proxy", "all_proxy",
}

func checkChildEnv(t *testing.T, out []string, proxyURL, session, token string) {
	t.Helper()
	seen := map[string]int{}
	tokenEntries := 0
	for _, entry := range out {
		name, value, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("malformed env entry %q", entry)
		}
		seen[name]++
		isProxy := false
		for _, want := range childEnvProxyNames {
			if name == want {
				isProxy = true
				if value != proxyURL {
					t.Fatalf("%s = %q, want %q", name, value, proxyURL)
				}
				break
			}
		}
		if isProxy {
			if !strings.Contains(value, token) {
				t.Fatalf("%s missing expected proxy token", name)
			}
		} else if name == "EGRESSGUARD_SESSION" {
			if value != session {
				t.Fatalf("EGRESSGUARD_SESSION = %q, want %q", value, session)
			}
			if strings.Contains(value, token) {
				t.Fatal("EGRESSGUARD_SESSION leaked the proxy token")
			}
		} else {
			switch strings.ToUpper(name) {
			case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "EGRESSGUARD_SESSION":
				t.Fatalf("inherited or mis-cased env entry survived: %q", entry)
			}
			if strings.Contains(name, token) || strings.Contains(value, token) {
				t.Fatalf("proxy token leaked into unrelated env entry %q", entry)
			}
		}
		if strings.Contains(value, token) {
			tokenEntries++
		}
	}
	for _, name := range childEnvProxyNames {
		if seen[name] != 1 {
			t.Fatalf("%s appears %d times, want 1", name, seen[name])
		}
	}
	if seen["EGRESSGUARD_SESSION"] != 1 {
		t.Fatalf("EGRESSGUARD_SESSION appears %d times, want 1", seen["EGRESSGUARD_SESSION"])
	}
	if tokenEntries != len(childEnvProxyNames) {
		t.Fatalf("proxy token appeared in %d env entries, want %d", tokenEntries, len(childEnvProxyNames))
	}
}

func TestChildEnvStripsInheritedSettings(t *testing.T) {
	token := "fake-token-not-a-secret"
	proxyURL := "http://egressguard:" + token + "@127.0.0.1:43210"
	session := "new-session-id"
	env := []string{
		"PATH=/usr/bin",
		"KEEP=value=with=equals",
		"lowercase=keep",
		"http_proxy=http://stale.invalid:1",
		"HTTP_PROXY=http://stale.invalid:2",
		"HtTp_PrOxY=http://stale.invalid:3",
		"https_proxy=http://stale.invalid:4",
		"HTTPS_PROXY=http://stale.invalid:5",
		"Https_Proxy=http://stale.invalid:6",
		"all_proxy=http://stale.invalid:7",
		"ALL_PROXY=http://stale.invalid:8",
		"All_Proxy=http://stale.invalid:9",
		"no_proxy=localhost",
		"NO_PROXY=*",
		"No_Proxy=127.0.0.1",
		"EGRESSGUARD_SESSION=old-" + token,
		"egressguard_session=old-lower",
	}
	out := ChildEnv(env, proxyURL, session)
	checkChildEnv(t, out, proxyURL, session, token)
	for _, want := range []string{"PATH=/usr/bin", "KEEP=value=with=equals", "lowercase=keep"} {
		found := false
		for _, entry := range out {
			if entry == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("unrelated env entry %q was not preserved", want)
		}
	}
	if len(out) != 10 {
		t.Fatalf("got %d env entries, want 10: %v", len(out), out)
	}
}

func mixEnvCase(name string, bits uint8) string {
	b := []byte(strings.ToLower(name))
	for i := range b {
		if b[i] >= 'a' && b[i] <= 'z' && (bits>>uint(i%8))&1 == 1 {
			b[i] = b[i] - 'a' + 'A'
		}
	}
	return string(b)
}

func FuzzChildEnv(f *testing.F) {
	f.Add([]byte("seed"), uint8(0))
	f.Add([]byte{}, uint8(255))
	f.Fuzz(func(t *testing.T, data []byte, variant uint8) {
		sum := sha256.Sum256(data)
		token := hex.EncodeToString(sum[:8])
		sessSum := sha256.Sum256(append([]byte("session:"), data...))
		session := hex.EncodeToString(sessSum[:8])
		proxyURL := "http://egressguard:" + token + "@127.0.0.1:3128"

		bits := variant
		if len(data) > 0 {
			bits ^= data[0]
		}
		env := []string{"PATH=/usr/bin", "KEEP=value=with=equals", "lowercase=keep"}
		for i, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "EGRESSGUARD_SESSION"} {
			env = append(env, mixEnvCase(name, bits+uint8(i))+"=stale-"+token+"-inherited")
		}
		checkChildEnv(t, ChildEnv(env, proxyURL, session), proxyURL, session, token)
	})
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
