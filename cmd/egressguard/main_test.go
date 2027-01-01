package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestHelperProcess is only active when invoked as the child command by the
// tests below.
func TestHelperProcess(t *testing.T) {
	switch os.Getenv("EG_TEST_HELPER") {
	case "":
		return
	case "1":
		marker := os.Getenv("EG_TEST_MARKER")
		if err := os.WriteFile(marker, []byte("started"), 0o600); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	case "7":
		os.Exit(7)
	case "blocked":
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		resp, err := client.Get("http://blocked.invalid/blocked-path")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Egressguard-Reason") == "" {
			fmt.Fprintf(os.Stderr, "unexpected blocked response: %d %q\n", resp.StatusCode, resp.Header.Get("X-Egressguard-Reason"))
			os.Exit(4)
		}
		os.Exit(0)
	case "secret":
		secret := os.Getenv("EG_TEST_SECRET")
		target := os.Getenv("EG_TEST_TARGET")
		if secret == "" || target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET or EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req, err := http.NewRequest(http.MethodPost, target+"/v1/notes", strings.NewReader(`{"note":"`+secret+`"}`))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			fmt.Fprintf(os.Stderr, "allowed-host secret request got %d\n", resp.StatusCode)
			os.Exit(4)
		}
		resp, err = client.Get("http://blocked.invalid/" + secret)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			fmt.Fprintf(os.Stderr, "blocked-host secret path got %d\n", resp.StatusCode)
			os.Exit(5)
		}
		os.Exit(0)
	case "redact":
		secret := os.Getenv("EG_TEST_SECRET")
		target := os.Getenv("EG_TEST_TARGET")
		if secret == "" || target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET or EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req, err := http.NewRequest(http.MethodPost, target+"/v1/notes", strings.NewReader(`{"note":"`+secret+`"}`))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "redacted body request got %d\n", resp.StatusCode)
			os.Exit(4)
		}
		resp, err = client.Get(target + "/v1/search?q=" + url.QueryEscape(secret))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "redacted query request got %d\n", resp.StatusCode)
			os.Exit(5)
		}
		os.Exit(0)
	}
	os.Exit(3)
}

func helperProxyClient() (*http.Client, error) {
	proxyURL := os.Getenv("HTTP_PROXY")
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("bad HTTP_PROXY %q", proxyURL)
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(u)},
	}, nil
}

const e2ePolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-test",
  "name": "e2e test",
  "default_action": "deny",
  "destinations": [
    {"id": "local-upstream", "host": "127.0.0.1", "scheme": "http", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": 50,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 5
  },
  "redaction": {
    "enabled": true,
    "patterns": [
      {"name": "fake-key", "regex": "sk-fake-[0-9a-f]{32}", "action": "block"}
    ],
    "headers": ["Authorization"],
    "body_scan": true
  },
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`

const e2eRedactPolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-redact-test",
  "name": "e2e redact test",
  "default_action": "deny",
  "destinations": [
    {"id": "local-upstream", "host": "127.0.0.1", "scheme": "http", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": 50,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 5
  },
  "redaction": {
    "enabled": true,
    "patterns": [
      {"name": "redact-key", "regex": "sk-redact-[0-9a-f]{32}", "action": "redact"}
    ],
    "headers": ["Authorization"],
    "body_scan": true
  },
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`

func writePolicyFile(t *testing.T, dir, text string) string {
	t.Helper()
	path := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeE2EPolicy(t *testing.T, dir string) string {
	t.Helper()
	return writePolicyFile(t, dir, e2ePolicy)
}

func writeRedactPolicy(t *testing.T, dir string) string {
	t.Helper()
	return writePolicyFile(t, dir, e2eRedactPolicy)
}

func TestPolicyValidate(t *testing.T) {
	var out, errb bytes.Buffer
	good := filepath.Join("..", "..", "examples", "egress-policy.example.json")
	if code := run([]string{"policy", "validate", good}, nil, &out, &errb); code != 0 {
		t.Fatalf("example policy: exit %d: %s", code, errb.String())
	}
	if code := run([]string{"policy", "validate", filepath.Join(t.TempDir(), "missing.json")}, nil, &out, &errb); code != 1 {
		t.Fatalf("missing policy should exit 1, got %d", code)
	}
}

func TestCLIInformationalCommands(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"version", []string{"version"}},
		{"help", []string{"help"}},
		{"-h", []string{"-h"}},
		{"--help", []string{"--help"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			if code := run(tc.args, nil, &out, &errb); code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, errb.String())
			}
			if errb.Len() != 0 {
				t.Fatalf("unexpected stderr: %q", errb.String())
			}
			if tc.name == "version" {
				if strings.TrimSpace(out.String()) != version {
					t.Fatalf("version output = %q, want %q", out.String(), version)
				}
			} else if !strings.Contains(out.String(), "Usage:") {
				t.Fatalf("help output missing Usage: %q", out.String())
			}
		})
	}
}

func TestCLIUsageErrors(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"no args", nil, "Usage:"},
		{"unknown command", []string{"bogus"}, `unknown command "bogus"`},
		{"policy missing args", []string{"policy"}, "Usage:"},
		{"policy validate missing path", []string{"policy", "validate"}, "Usage:"},
		{"policy unknown subcommand", []string{"policy", "other", "file.json"}, "Usage:"},
		{"run missing policy", []string{"run"}, "--policy is required"},
		{"run unknown flag", []string{"run", "--nope"}, "flag provided but not defined"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			if code := run(tc.args, nil, &out, &errb); code != 2 {
				t.Fatalf("exit = %d, want 2 (stderr %q)", code, errb.String())
			}
			if out.Len() != 0 {
				t.Fatalf("unexpected stdout: %q", out.String())
			}
			if !strings.Contains(errb.String(), tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errb.String(), tc.wantErr)
			}
		})
	}
}

func TestRunWithPolicyMissingCommand(t *testing.T) {
	good := filepath.Join("..", "..", "examples", "egress-policy.example.json")
	var out, errb bytes.Buffer
	if code := run([]string{"run", "--policy", good}, nil, &out, &errb); code != 2 {
		t.Fatalf("exit = %d, want 2 (stdout %q, stderr %q)", code, out.String(), errb.String())
	}
	if out.Len() != 0 {
		t.Fatalf("unexpected stdout: %q", out.String())
	}
	if !strings.Contains(errb.String(), "no command given") {
		t.Fatalf("stderr %q missing no-command error", errb.String())
	}
}

func TestCLIRejectsMalformedPolicyJSON(t *testing.T) {
	base, err := os.ReadFile(filepath.Join("..", "..", "examples", "egress-policy.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"trailing closing brace": string(base) + "}",
		"trailing token":         string(base) + "null",
		"duplicate key": strings.Replace(string(base),
			`"name": "Coding-agent default",`,
			`"name": "Coding-agent default", "name": "duplicate",`, 1),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			policyPath := filepath.Join(t.TempDir(), "bad-policy.json")
			if err := os.WriteFile(policyPath, []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}

			var out, errb bytes.Buffer
			if code := run([]string{"policy", "validate", policyPath}, nil, &out, &errb); code != 1 {
				t.Fatalf("policy validate exit = %d, want 1 (stderr %q)", code, errb.String())
			}
			if !strings.Contains(errb.String(), "policy is invalid") {
				t.Fatalf("validate stderr missing invalid-policy message: %q", errb.String())
			}

			marker := filepath.Join(t.TempDir(), "child-started")
			t.Setenv("EG_TEST_HELPER", "1")
			t.Setenv("EG_TEST_MARKER", marker)
			out.Reset()
			errb.Reset()
			args := []string{"run", "--policy", policyPath, "--", os.Args[0], "-test.run=TestHelperProcess"}
			if code := run(args, nil, &out, &errb); code != 1 {
				t.Fatalf("run exit = %d, want 1 (stderr %q)", code, errb.String())
			}
			if out.Len() != 0 {
				t.Fatalf("run wrote stdout for invalid policy: %q", out.String())
			}
			if !strings.Contains(errb.String(), "not starting") {
				t.Fatalf("run stderr missing fail-closed message: %q", errb.String())
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("child command started for invalid policy (stat err %v)", err)
			}
		})
	}
}

func TestRunEndToEndBlockedRequestLogging(t *testing.T) {
	dir := t.TempDir()
	policyPath := writeE2EPolicy(t, dir)
	logPath := filepath.Join(dir, "blocked.jsonl")
	t.Setenv("EG_TEST_HELPER", "blocked")
	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		`"kind":"http"`, `"host":"blocked.invalid"`, `"path":"/blocked-path"`,
		`"decision":"deny"`, `"rule":"default"`, `"status":403`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("audit log missing %s: %s", want, text)
		}
	}
}

func TestRunEndToEndExitCode(t *testing.T) {
	dir := t.TempDir()
	policyPath := writeE2EPolicy(t, dir)
	logPath := filepath.Join(dir, "exit.jsonl")
	t.Setenv("EG_TEST_HELPER", "7")
	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 7 {
		t.Fatalf("run exit = %d, want 7; stderr = %s", code, errb.String())
	}
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("session log was not created: %v", err)
	}
}

func TestRunEndToEndFakeSecretHandling(t *testing.T) {
	dir := t.TempDir()
	policyPath := writeE2EPolicy(t, dir)
	logPath := filepath.Join(dir, "secret.jsonl")

	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-fake-" + hex.EncodeToString(raw)
	t.Setenv("EG_TEST_HELPER", "secret")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	t.Setenv("EG_TEST_SECRET", secret)

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream received %d requests, want 0", hits.Load())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, secret) {
		t.Fatalf("fake secret leaked into audit log: %s", text)
	}
	for _, want := range []string{
		`"decision":"secret"`, `"rule":"pattern:fake-key"`,
		`"host":"blocked.invalid"`, `[REDACTED:fake-key]`, `"status":403`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("audit log missing %s: %s", want, text)
		}
	}
}

func TestRunEndToEndRedactAction(t *testing.T) {
	dir := t.TempDir()
	policyPath := writeRedactPolicy(t, dir)
	logPath := filepath.Join(dir, "redact.jsonl")

	var mu sync.Mutex
	var bodies, queries []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		queries = append(queries, r.URL.Query().Get("q"))
		mu.Unlock()
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-redact-" + hex.EncodeToString(raw)
	t.Setenv("EG_TEST_HELPER", "redact")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	t.Setenv("EG_TEST_SECRET", secret)

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	mu.Lock()
	gotBodies := strings.Join(bodies, "\n")
	gotQueries := strings.Join(queries, "\n")
	mu.Unlock()
	if !strings.Contains(gotBodies, "[REDACTED:redact-key]") {
		t.Fatalf("upstream body did not receive placeholder: %q", gotBodies)
	}
	if strings.Contains(gotBodies, secret) {
		t.Fatal("fake secret reached the upstream body")
	}
	if !strings.Contains(gotQueries, "[REDACTED:redact-key]") {
		t.Fatalf("upstream query did not receive placeholder: %q", gotQueries)
	}
	if strings.Contains(gotQueries, secret) {
		t.Fatal("fake secret reached the upstream query")
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, secret) {
		t.Fatalf("fake secret leaked into audit log: %s", text)
	}
	if !strings.Contains(text, `"redacted":["redact-key"]`) {
		t.Fatalf("audit log missing redacted pattern name: %s", text)
	}
	if strings.Count(text, "\n") != 2 {
		t.Fatalf("audit log has %d lines, want 2: %s", strings.Count(text, "\n"), text)
	}
}

func TestRunRefusesInvalidPolicy(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", filepath.Join(t.TempDir(), "missing.json"), "--", "echo", "hi"}, nil, &out, &errb)
	if code != 1 || out.Len() != 0 {
		t.Fatalf("invalid policy must not start the command: exit %d, out %q", code, out.String())
	}
}

func TestRunHelpExitsZero(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"run", "--help"}, nil, &out, &errb); code != 0 {
		t.Fatalf("run --help exit = %d, want 0", code)
	}
}

func TestDoctorStatesLimits(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"doctor"}, nil, &out, &out); code != 0 {
		t.Fatal(code)
	}
	if !strings.Contains(out.String(), "not a sandbox") {
		t.Fatal("doctor must say this is not a sandbox")
	}
}
