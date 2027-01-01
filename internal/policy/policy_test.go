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

func TestNormalizeHostEdges(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{"plain", "Example.COM", "example.com", false},
		{"spaces and trailing dot", "  API.Example.COM.  ", "api.example.com", false},
		{"single label", "localhost", "localhost", false},
		{"underscore label", "_dmarc.example.com", "_dmarc.example.com", false},
		{"punycode", "XN--Bcher-KVA.example", "xn--bcher-kva.example", false},
		{"ipv4", "127.0.0.1", "127.0.0.1", false},
		{"ipv6 brackets and case", "[2001:DB8::1]", "2001:db8::1", false},
		{"ipv6 expanded", "0:0:0:0:0:0:0:1", "::1", false},
		{"ipv4-mapped ipv6", "::ffff:127.0.0.1", "127.0.0.1", false},
		{"empty", "", "", true},
		{"dot only", ".", "", true},
		{"empty label", "example..com", "", true},
		{"two trailing dots", "example.com..", "", true},
		{"label too long", strings.Repeat("a", 64) + ".com", "", true},
		{"host too long", strings.Repeat("a.", 127) + "com", "", true},
		{"leading hyphen", "-bad.example.com", "", true},
		{"trailing hyphen", "bad-.example.com", "", true},
		{"numeric short form", "127.1", "", true},
		{"numeric leading zero", "0177.0.0.1", "", true},
		{"hex host", "0x7f.0.0.1", "", true},
		{"non-ascii", "bücher.example", "", true},
		{"zoned ipv6", "[fe80::1%25eth0]", "", true},
		{"slash", "example.com/path", "", true},
		{"space inside", "example com", "", true},
		{"port included", "example.com:443", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeHost(tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("NormalizeHost(%q) error = %v, wantErr %v", tc.in, err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("NormalizeHost(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestDestinationMatchingEdges(t *testing.T) {
	p := withRules(t, `
    {"id": "wild-https", "host": "*.example.com", "ports": [443], "scheme": "https", "action": "allow"},
    {"id": "wild-any", "host": "*.any.test", "action": "allow"},
    {"id": "wild-mixed", "host": "*.Mixed.Test.", "action": "allow"},
    {"id": "ask-sub", "host": "ask.any.test", "action": "ask"},
    {"id": "deny-sub", "host": "deny.any.test", "action": "deny"},
    {"id": "port-deny", "host": "port.test", "ports": [443], "action": "deny"},
    {"id": "port-allow", "host": "port.test", "ports": [80], "action": "allow"},
    {"id": "local-v6", "host": "::1", "ports": [8080], "scheme": "http", "action": "allow"}`)
	tests := []struct {
		name    string
		scheme  string
		host    string
		port    int
		allowed bool
		rule    string
	}{
		{"wildcard scheme/port with case and dot", "https", "API.Example.COM.", 443, true, "wild-https"},
		{"wildcard nested subdomain", "https", "a.b.example.com", 443, true, "wild-https"},
		{"wildcard wrong scheme", "http", "api.example.com", 443, false, "default"},
		{"wildcard wrong port", "https", "api.example.com", 8443, false, "default"},
		{"wildcard does not match apex", "https", "example.com", 443, false, "default"},
		{"wildcard lookalike suffix", "https", "badexample.com", 443, false, "default"},
		{"wildcard any scheme", "http", "sub.any.test", 80, true, "wild-any"},
		{"policy pattern case and trailing dot", "https", "x.mixed.test", 443, true, "wild-mixed"},
		{"ask wins over allow", "https", "ask.any.test", 443, false, "ask-sub"},
		{"deny wins over allow", "https", "deny.any.test", 443, false, "deny-sub"},
		{"port-specific deny", "https", "port.test", 443, false, "port-deny"},
		{"port-specific allow", "http", "port.test", 80, true, "port-allow"},
		{"other port uses default", "http", "port.test", 8080, false, "default"},
		{"ipv6 brackets match port and scheme", "http", "[::1]", 8080, true, "local-v6"},
		{"ipv6 expanded matches", "http", "0:0:0:0:0:0:0:1", 8080, true, "local-v6"},
		{"ipv6 wrong port", "http", "::1", 80, false, "default"},
		{"ipv6 wrong scheme", "https", "::1", 8080, false, "default"},
		{"port too high", "http", "::1", 70000, false, "invalid-host"},
		{"negative port", "http", "::1", -1, false, "invalid-host"},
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

func TestDefaultAllowStillRejectsInvalidHost(t *testing.T) {
	p := mustParse(t, strings.Replace(minimal, `"default_action": "deny"`, `"default_action": "allow"`, 1))
	if d := p.Decide("https", "unknown.test", 443); !d.Allowed || d.Rule != "default" {
		t.Fatalf("unknown host should use allow default: %+v", d)
	}
	if d := p.Decide("https", "bad host", 443); d.Allowed || d.Rule != "invalid-host" {
		t.Fatalf("invalid host must still be denied: %+v", d)
	}
}

func TestInvalidPoliciesFailClosed(t *testing.T) {
	tests := map[string]string{
		"unknown field":         strings.Replace(minimal, `"name": "t"`, `"name": "t", "surprise": 1`, 1),
		"bad schema version":    strings.Replace(minimal, `"0.1.0"`, `"9.9.9"`, 1),
		"bad default action":    strings.Replace(minimal, `"default_action": "deny"`, `"default_action": "maybe"`, 1),
		"bad regex":             strings.Replace(minimal, `"regex": "sk-[A-Za-z0-9]{20,}"`, `"regex": "sk-["`, 1),
		"regex matches empty":   strings.Replace(minimal, `"regex": "sk-[A-Za-z0-9]{20,}"`, `"regex": ".*"`, 1),
		"bad wildcard":          strings.Replace(minimal, `"host": "allowed.test"`, `"host": "allowed*.test"`, 1),
		"wildcard on TLD":       strings.Replace(minimal, `"host": "allowed.test"`, `"host": "*.test"`, 1),
		"wildcard on IP":        strings.Replace(minimal, `"host": "allowed.test"`, `"host": "*.127.0.0.1"`, 1),
		"wildcard single label": strings.Replace(minimal, `"host": "allowed.test"`, `"host": "*.localhost"`, 1),
		"missing limits":        strings.Replace(minimal, `"limits":`, `"limitz":`, 1),
		"trailing data":         minimal + "{}",
		"trailing object":       minimal + "null",
		"trailing brace":        minimal + "}",
		"trailing bracket":      minimal + "]",
		"duplicate key":         strings.Replace(minimal, `"name": "t"`, `"name": "t", "name": "u"`, 1),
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

func FuzzDecide(f *testing.F) {
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "egress-policy.example.json"))
	if err != nil {
		f.Fatal(err)
	}
	p, err := Parse(data)
	if err != nil {
		f.Fatal(err)
	}
	f.Add("https", "api.openai.com", 443)
	f.Add("https", "API.OpenAI.COM.", 443)
	f.Add("https", "a.example.com", 443)
	f.Add("http", "169.254.169.254", 80)
	f.Add("http", "169.254.169.254", 443)
	f.Add("https", "", 443)
	f.Add("http", "127.1", 0)
	f.Add("ftp", "example.com", -1)
	f.Add("https", "[::1]", 70000)
	f.Fuzz(func(t *testing.T, scheme, host string, port int) {
		d := p.Decide(scheme, host, port)
		_, hostErr := NormalizeHost(host)
		invalid := hostErr != nil || port < 1 || port > 65535
		if invalid {
			if d.Allowed || d.Rule != "invalid-host" {
				t.Fatalf("Decide(%q,%q,%d) = %+v, want deny invalid-host", scheme, host, port, d)
			}
			if d.Reason == "" {
				t.Fatalf("Decide(%q,%q,%d) invalid-host denial missing reason", scheme, host, port)
			}
			return
		}
		if d.Rule == "invalid-host" {
			t.Fatalf("Decide(%q,%q,%d) rejected a valid host/port: %+v", scheme, host, port, d)
		}
		switch d.Action {
		case ActionAllow, ActionDeny, ActionAsk:
		default:
			t.Fatalf("Decide(%q,%q,%d) returned unknown action %q", scheme, host, port, d.Action)
		}
		if d.Allowed != (d.Action == ActionAllow) {
			t.Fatalf("Decide(%q,%q,%d) allowed=%v action=%q disagree", scheme, host, port, d.Allowed, d.Action)
		}
		if !d.Allowed && d.Reason == "" {
			t.Fatalf("Decide(%q,%q,%d) denied without a reason: %+v", scheme, host, port, d)
		}
	})
}

func FuzzNormalizeHost(f *testing.F) {
	for _, host := range []string{
		"example.com", "Example.COM.", "  API.Example.COM.  ", "[::1]", "127.0.0.1",
		"::ffff:127.0.0.1", "", "*.example.com", "a..b", "xn--bcher-kva.example",
	} {
		f.Add(host)
	}
	f.Fuzz(func(t *testing.T, host string) {
		got, err := NormalizeHost(host)
		if err != nil {
			if got != "" {
				t.Fatalf("NormalizeHost(%q) = %q with error %v", host, got, err)
			}
			return
		}
		if got == "" {
			t.Fatalf("NormalizeHost(%q) returned empty host and nil error", host)
		}
		again, err := NormalizeHost(got)
		if err != nil || again != got {
			t.Fatalf("NormalizeHost not idempotent for %q: first %q, second %q, err %v", host, got, again, err)
		}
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

func withRules(t *testing.T, rules string) *Policy {
	t.Helper()
	doc := strings.Replace(minimal,
		`{"id": "allowed", "host": "allowed.test", "action": "allow"}`, rules, 1)
	if doc == minimal {
		t.Fatal("test policy rules replacement did not match")
	}
	return mustParse(t, doc)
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
