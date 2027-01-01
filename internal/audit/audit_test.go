package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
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

var allowedRecordKeys = map[string]bool{
	"time": true, "session": true, "kind": true, "method": true,
	"host": true, "port": true, "path": true, "decision": true,
	"rule": true, "reason": true, "status": true, "redacted": true,
	"uninspected": true, "bytes_out": true, "bytes_in": true,
}

func TestRecordFieldsAreMetadataOnly(t *testing.T) {
	typ := reflect.TypeOf(Record{})
	seen := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		tag := strings.Split(field.Tag.Get("json"), ",")[0]
		if tag == "" || tag == "-" {
			t.Fatalf("Record field %s has no JSON tag", field.Name)
		}
		if !allowedRecordKeys[tag] {
			t.Fatalf("unexpected audit field %s (%q)", field.Name, tag)
		}
		lower := strings.ToLower(tag + " " + field.Name)
		for _, forbidden := range []string{"body", "header", "query", "cookie", "authorization", "secret", "payload"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("audit field %s (%q) looks sensitive", field.Name, tag)
			}
		}
		seen[tag] = true
	}
	if len(seen) != len(allowedRecordKeys) {
		t.Fatalf("Record exposes keys %v, want %v", seen, allowedRecordKeys)
	}
}

func FuzzRecordSerialization(f *testing.F) {
	f.Add("s1", "blocked.invalid", "/path", "reason")
	f.Add("s\n2", "host\nline", "/p?q=1", "r\r\n")
	f.Add("", "", "", "")
	f.Fuzz(func(t *testing.T, session, host, path, reason string) {
		var buf bytes.Buffer
		l := New(&buf)
		var redacted []string
		if reason != "" {
			redacted = []string{reason}
		}
		want := Record{
			Session: session, Kind: "http", Method: "GET",
			Host: host, Port: 8080, Path: path,
			Decision: "deny", Rule: "default", Reason: reason,
			Status: 403, Redacted: redacted, Uninspected: true,
			BytesOut: 1, BytesIn: 2,
		}
		l.Write(want)
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		b := buf.Bytes()
		if bytes.Count(b, []byte("\n")) != 1 || !bytes.HasSuffix(b, []byte("\n")) {
			t.Fatalf("record is not one JSON line: %q", b)
		}
		line := bytes.TrimSuffix(b, []byte("\n"))
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(line, &raw); err != nil {
			t.Fatalf("record is not valid JSON: %v: %s", err, line)
		}
		for key := range raw {
			if !allowedRecordKeys[key] {
				t.Fatalf("unexpected audit field %q", key)
			}
		}
		var got Record
		if err := json.Unmarshal(line, &got); err != nil {
			t.Fatalf("decode record: %v", err)
		}
		if got.Time.IsZero() {
			t.Fatal("time was not filled in")
		}
		if got.Kind != want.Kind || got.Method != want.Method ||
			got.Port != want.Port || got.Decision != want.Decision ||
			got.Status != want.Status || got.Uninspected != want.Uninspected ||
			got.BytesOut != want.BytesOut || got.BytesIn != want.BytesIn {
			t.Fatalf("fixed fields changed: got %+v, want %+v", got, want)
		}
		if utf8.ValidString(session) && got.Session != session {
			t.Fatalf("session round-trip failed: %q -> %q", session, got.Session)
		}
		if utf8.ValidString(host) && got.Host != host {
			t.Fatalf("host round-trip failed: %q -> %q", host, got.Host)
		}
		if utf8.ValidString(path) && got.Path != path {
			t.Fatalf("path round-trip failed: %q -> %q", path, got.Path)
		}
		if utf8.ValidString(reason) && got.Reason != reason {
			t.Fatalf("reason round-trip failed: %q -> %q", reason, got.Reason)
		}
	})
}
