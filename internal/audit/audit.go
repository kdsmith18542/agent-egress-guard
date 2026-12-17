// Package audit writes a local JSONL log of proxy decisions.
//
// Records hold metadata only: no request or response bodies, no header
// values and no query strings, since any of those can carry secrets. Nothing
// is sent over the network.
package audit

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Record is one decision.
type Record struct {
	Time        time.Time `json:"time"`
	Session     string    `json:"session"`
	Kind        string    `json:"kind"` // "http" or "connect"
	Method      string    `json:"method,omitempty"`
	Host        string    `json:"host,omitempty"`
	Port        int       `json:"port,omitempty"`
	Path        string    `json:"path,omitempty"` // URL path only, never the query
	Decision    string    `json:"decision"`       // allow, deny, limit, secret, error
	Rule        string    `json:"rule,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Status      int       `json:"status,omitempty"`
	Redacted    []string  `json:"redacted,omitempty"`    // pattern names only
	Uninspected bool      `json:"uninspected,omitempty"` // tunnel contents not visible
	BytesOut    int64     `json:"bytes_out,omitempty"`
	BytesIn     int64     `json:"bytes_in,omitempty"`
}

// Log is a concurrency-safe JSONL writer. A nil *Log discards records.
type Log struct {
	mu  sync.Mutex
	w   io.Writer
	c   io.Closer
	err error
}

// Open creates (or appends to) a log file readable only by the current user.
func Open(path string) (*Log, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &Log{w: f, c: f}, nil
}

// New wraps a writer, for tests.
func New(w io.Writer) *Log { return &Log{w: w} }

// Write appends one record. The first write error is kept and reported by
// Close; later records are dropped.
func (l *Log) Write(r Record) {
	if l == nil {
		return
	}
	if r.Time.IsZero() {
		r.Time = time.Now().UTC()
	}
	b, err := json.Marshal(r)
	if err != nil {
		return
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return
	}
	_, l.err = l.w.Write(b)
}

// Close flushes and closes the file.
func (l *Log) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.c != nil {
		if err := l.c.Close(); l.err == nil {
			l.err = err
		}
		l.c = nil
	}
	return l.err
}
