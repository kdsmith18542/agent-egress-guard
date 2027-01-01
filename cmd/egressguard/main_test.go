package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestHelperProcess is only active when invoked as the child command by the
// tests below. It records that it started in the marker file.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("EG_TEST_HELPER") != "1" {
		return
	}
	marker := os.Getenv("EG_TEST_MARKER")
	if err := os.WriteFile(marker, []byte("started"), 0o600); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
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
