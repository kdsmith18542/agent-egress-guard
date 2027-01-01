package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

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
