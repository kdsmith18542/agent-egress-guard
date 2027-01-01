// Package scan checks outbound plain-HTTP requests for secret patterns.
//
// This is best-effort pattern matching, not a guarantee: a secret that does
// not match a configured pattern, or that is encoded, compressed or split,
// passes through. Matched values are never returned or logged; only the
// pattern name is.
package scan

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/kdsmith18542/agent-egress-guard/internal/policy"
)

// MaxBodyBytes is the largest request body the scanner reads. A larger body
// is blocked rather than forwarded unscanned.
const MaxBodyBytes = 1 << 20

// ErrBodyTooLarge reports a body that could not be scanned in full.
var ErrBodyTooLarge = errors.New("request body is larger than the scan limit")

// Result lists what the scan found. Blocked names the first block pattern
// that matched; Redacted lists redact patterns that were applied.
type Result struct {
	Blocked  string
	Redacted []string
}

// Request scans the URL, header values and, when scanBody is true, the body
// of r. Redact patterns are applied to r in place. The body is always left
// readable for forwarding.
func Request(r *http.Request, patterns []policy.CompiledPattern, scanBody bool) (Result, error) {
	var res Result
	if len(patterns) == 0 {
		return res, nil
	}

	var body []byte
	if scanBody && r.Body != nil && r.Body != http.NoBody {
		b, err := io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
		_ = r.Body.Close()
		if err != nil {
			return res, err
		}
		if len(b) > MaxBodyBytes {
			return res, ErrBodyTooLarge
		}
		body = b
	}

	// Block patterns are checked first, on everything, before any redaction.
	for _, p := range patterns {
		if p.Action != "block" {
			continue
		}
		if matchRequest(r, body, p) {
			res.Blocked = p.Name
			setBody(r, body, scanBody)
			return res, nil
		}
	}

	for _, p := range patterns {
		if p.Action != "redact" || !matchRequest(r, body, p) {
			continue
		}
		res.Redacted = append(res.Redacted, p.Name)
		repl := []byte("[REDACTED:" + p.Name + "]")
		r.URL.Path = string(p.Re.ReplaceAll([]byte(r.URL.Path), repl))
		r.URL.RawPath = ""
		r.URL.RawQuery = string(p.Re.ReplaceAll([]byte(r.URL.RawQuery), []byte(url.QueryEscape(string(repl)))))
		r.URL.User = nil
		for k, vs := range r.Header {
			for i, v := range vs {
				r.Header[k][i] = string(p.Re.ReplaceAll([]byte(v), repl))
			}
		}
		body = p.Re.ReplaceAll(body, repl)
		// A value that is percent-encoded in the URL can match after decoding
		// but survive the replacement. Block rather than forward it.
		if matchRequest(r, body, p) {
			res.Blocked = p.Name
			res.Redacted = nil
			break
		}
	}
	setBody(r, body, scanBody)
	return res, nil
}

func setBody(r *http.Request, body []byte, scanned bool) {
	if !scanned || r.Body == nil || r.Body == http.NoBody {
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	r.TransferEncoding = nil
}

func matchRequest(r *http.Request, body []byte, p policy.CompiledPattern) bool {
	u := *r.URL
	if p.Re.MatchString(u.String()) {
		return true
	}
	if raw, err := url.PathUnescape(u.EscapedPath()); err == nil && p.Re.MatchString(raw) {
		return true
	}
	if q, err := url.QueryUnescape(u.RawQuery); err == nil && p.Re.MatchString(q) {
		return true
	}
	for k, vs := range r.Header {
		if p.Re.MatchString(k) {
			return true
		}
		for _, v := range vs {
			if p.Re.MatchString(v) {
				return true
			}
		}
	}
	return body != nil && p.Re.Match(body)
}
