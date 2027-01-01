package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func examplePolicy(t *testing.T) *Policy {
	t.Helper()
	p, err := Load(filepath.Join("..", "..", "examples", "egress-policy.example.json"))
	if err != nil {
		t.Fatalf("example policy should load: %v", err)
	}
	return p
}

func TestRepoPoliciesLoad(t *testing.T) {
	examplePolicy(t)
	if _, err := Load(filepath.Join("..", "..", "demos", "demo.policy.json")); err != nil {
		t.Fatalf("demo policy should load: %v", err)
	}
}

func TestStarterPolicyIsNarrow(t *testing.T) {
	p, err := Load(filepath.Join("..", "..", "examples", "coding-agent.policy.json"))
	if err != nil {
		t.Fatalf("starter policy should load: %v", err)
	}
	tests := []struct {
		scheme, host string
		port         int
		want         bool
	}{
		{"https", "api.anthropic.com", 443, true},
		{"https", "github.com", 443, true},
		{"http", "github.com", 80, false},
		{"https", "github.com", 22, false},
		{"https", "example.com", 443, false},
		{"http", "169.254.169.254", 80, false},
		{"http", "127.0.0.1", 8080, false},
		{"http", "localhost", 8080, false},
	}
	for _, tt := range tests {
		if got := p.Decide(tt.scheme, tt.host, tt.port).Allowed; got != tt.want {
			t.Errorf("%s %s:%d allowed = %v, want %v", tt.scheme, tt.host, tt.port, got, tt.want)
		}
	}
}

func TestDecide(t *testing.T) {
	p := examplePolicy(t)
	tests := []struct {
		name    string
		scheme  string
		host    string
		port    int
		allowed bool
		rule    string
	}{
		{"allowed exact host", "https", "api.openai.com", 443, true, "openai"},
		{"host is case-insensitive", "https", "API.OpenAI.com", 443, true, "openai"},
		{"trailing dot", "https", "api.openai.com.", 443, true, "openai"},
		{"wrong port falls to default", "https", "api.openai.com", 8443, false, "default"},
		{"wrong scheme falls to default", "http", "api.openai.com", 443, false, "default"},
		{"unknown host uses default (ask is denied)", "https", "evil.test", 443, false, "default"},
		{"lookalike suffix is not a match", "https", "api.openai.com.evil.test", 443, false, "default"},
		{"lookalike prefix is not a match", "https", "xapi.openai.com", 443, false, "default"},
		{"wildcard matches subdomain (ask)", "https", "a.example.com", 443, false, "unrecognized-example-domain"},
		{"wildcard does not match apex", "https", "example.com", 443, false, "default"},
		{"metadata IP denied", "http", "169.254.169.254", 80, false, "metadata-endpoint"},
		{"numeric short form rejected", "http", "169.254.43518", 80, false, "invalid-host"},
		{"hex host rejected", "http", "0xa9.0xfe.0xa9.0xfe", 80, false, "invalid-host"},
		{"non-ASCII host rejected", "https", "аpi.openai.com", 443, false, "invalid-host"},
		{"empty host rejected", "https", "", 443, false, "invalid-host"},
		{"bad characters rejected", "https", "api.openai.com/x", 443, false, "invalid-host"},
		{"port zero rejected", "https", "api.openai.com", 0, false, "invalid-host"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := p.Decide(tc.scheme, tc.host, tc.port)
			if d.Allowed != tc.allowed || d.Rule != tc.rule {
				t.Fatalf("Decide(%q,%q,%d) = %+v, want allowed=%v rule=%q", tc.scheme, tc.host, tc.port, d, tc.allowed, tc.rule)
			}
			if !d.Allowed && d.Reason == "" {
				t.Fatal("a block must carry a reason")
			}
		})
	}
}

func TestDenyWinsOverAllow(t *testing.T) {
	p := mustParse(t, strings.Replace(minimal, `"destinations": [`, `"destinations": [
    {"id": "all-example", "host": "*.example.com", "action": "allow"},
    {"id": "bad-example", "host": "bad.example.com", "action": "deny"},`, 1))
	if d := p.Decide("https", "bad.example.com", 443); d.Allowed || d.Rule != "bad-example" {
		t.Fatalf("deny should win: %+v", d)
	}
	if d := p.Decide("https", "good.example.com", 443); !d.Allowed {
		t.Fatalf("wildcard allow should match: %+v", d)
	}
}

func TestIPv6(t *testing.T) {
	p := mustParse(t, strings.Replace(minimal, `"host": "allowed.test"`, `"host": "::1"`, 1))
	if d := p.Decide("http", "[::1]", 80); !d.Allowed {
		t.Fatalf("bracketed IPv6 should match: %+v", d)
	}
	if d := p.Decide("http", "0:0:0:0:0:0:0:1", 80); !d.Allowed {
		t.Fatalf("expanded IPv6 should match: %+v", d)
	}
}

func TestInvalidPoliciesFailClosed(t *testing.T) {
	tests := map[string]string{
		"unknown field":       strings.Replace(minimal, `"name": "t"`, `"name": "t", "surprise": 1`, 1),
		"bad schema version":  strings.Replace(minimal, `"0.1.0"`, `"9.9.9"`, 1),
		"bad default action":  strings.Replace(minimal, `"default_action": "deny"`, `"default_action": "maybe"`, 1),
		"bad regex":           strings.Replace(minimal, `"regex": "sk-[A-Za-z0-9]{20,}"`, `"regex": "sk-["`, 1),
		"regex matches empty": strings.Replace(minimal, `"regex": "sk-[A-Za-z0-9]{20,}"`, `"regex": ".*"`, 1),
		"bad wildcard":        strings.Replace(minimal, `"host": "allowed.test"`, `"host": "allowed*.test"`, 1),
		"wildcard on TLD":     strings.Replace(minimal, `"host": "allowed.test"`, `"host": "*.test"`, 1),
		"missing limits":      strings.Replace(minimal, `"limits":`, `"limitz":`, 1),
		"trailing data":       minimal + "{}",
		"trailing object":     minimal + "null",
		"trailing brace":      minimal + "}",
		"trailing bracket":    minimal + "]",
		"duplicate key":       strings.Replace(minimal, `"name": "t"`, `"name": "t", "name": "u"`, 1),
		"duplicate nested key": strings.Replace(minimal, `"max_requests_per_minute": 10,`,
			`"max_requests_per_minute": 10, "max_requests_per_minute": 99,`, 1),
		"secret as credential_ref": strings.Replace(minimal, `"action": "allow"`,
			`"action": "allow", "credential_ref": "sk-`+strings.Repeat("a", 24)+`"`, 1),
		"duplicate id": strings.Replace(minimal, `"destinations": [`,
			`"destinations": [{"id": "allowed", "host": "other.test", "action": "deny"},`, 1),
	}
	for name, doc := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(doc)); err == nil {
				t.Fatal("policy should be rejected")
			}
		})
	}
}

func TestCredentialRefMustBeKeychainReference(t *testing.T) {
	doc := strings.Replace(minimal, `"audit":`, `"credentials": {"enabled": true, "entries": [
      {"ref": "sk-`+strings.Repeat("b", 30)+`", "destination_id": "allowed", "header": "Authorization"}]},
    "audit":`, 1)
	_, err := Parse([]byte(doc))
	if err == nil {
		t.Fatal("a literal-looking secret in credentials must be rejected")
	}
	if strings.Contains(err.Error(), strings.Repeat("b", 30)) {
		t.Fatal("the error must not echo the value")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(minimal))
	f.Add([]byte(minimal + "\n"))
	f.Add([]byte(""))
	f.Add([]byte("{"))
	f.Add([]byte("null"))
	f.Add([]byte("[]"))
	f.Add([]byte(minimal + "}"))
	f.Add([]byte(minimal + "null"))
	f.Add([]byte(strings.Replace(minimal, `"name": "t"`, `"name": "t", "name": "u"`, 1)))
	f.Add([]byte(strings.Replace(minimal, `"default_action": "deny"`, `"default_action": "maybe"`, 1)))
	f.Add([]byte(strings.Replace(minimal, `"regex": "sk-[A-Za-z0-9]{20,}"`, `"regex": "sk-["`, 1)))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if err != nil {
			if p != nil {
				t.Fatalf("Parse returned both error and policy: %v", err)
			}
			return
		}
		if p == nil {
			t.Fatal("Parse returned nil policy and nil error")
		}
		if err := p.validate(); err != nil {
			t.Fatalf("Parse accepted an invalid policy: %v", err)
		}
		_ = p.Decide("https", "example.test", 443)
		_ = p.Patterns()
		_ = p.LogPatterns()
		_ = p.AuditEnabled()
	})
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.json")); err == nil {
		t.Fatal("missing file should fail")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil {
		t.Fatal("truncated file should fail")
	}
}

func mustParse(t *testing.T, doc string) *Policy {
	t.Helper()
	p, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return p
}

const minimal = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:test",
  "name": "t",
  "default_action": "deny",
  "destinations": [
    {"id": "allowed", "host": "allowed.test", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": 10,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 1,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 3
  },
  "redaction": {
    "enabled": true,
    "patterns": [{"name": "key", "regex": "sk-[A-Za-z0-9]{20,}", "action": "block"}],
    "headers": ["Authorization"]
  },
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`
