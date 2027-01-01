package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOpenWritesJSONLAndAppends(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sessions")
	path := filepath.Join(dir, "session.jsonl")

	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Write(Record{Session: "s1", Decision: "deny", Host: "blocked.invalid"})
	l.Write(Record{Session: "s1", Decision: "allow", Host: "allowed.test", BytesIn: 12})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Write(Record{Session: "s2", Decision: "allow", Host: "other.test"})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var records []Record
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("line is not JSON: %v: %s", err, sc.Text())
		}
		if r.Time.IsZero() {
			t.Fatal("time was not filled in")
		}
		records = append(records, r)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 {
		t.Fatalf("got %d records, want 3", len(records))
	}
	if records[0].Decision != "deny" || records[1].BytesIn != 12 || records[2].Session != "s2" {
		t.Fatalf("unexpected records: %+v", records)
	}

	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("log mode = %v (%v), want 0600", info.Mode().Perm(), err)
		}
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("log dir mode = %v (%v), want 0700", info.Mode().Perm(), err)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteErrorIsReportedOnClose(t *testing.T) {
	l := New(failingWriter{})
	l.Write(Record{Session: "s1", Decision: "allow"})
	if err := l.Close(); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("Close() error = %v, want disk full", err)
	}
}

func TestNilLogIsNoop(t *testing.T) {
	var l *Log
	l.Write(Record{Decision: "allow"})
	if err := l.Close(); err != nil {
		t.Fatalf("nil log Close() = %v", err)
	}
}
