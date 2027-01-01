package scan

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/kdsmith18542/agent-egress-guard/internal/policy"
)

// fakeKey makes a new fake secret for each test, so no fixed key-shaped
// string lives in the repository.
func fakeKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "sk-faketest" + hex.EncodeToString(b)
}

func pats(action string) []policy.CompiledPattern {
	return []policy.CompiledPattern{{Name: "key", Action: action, Re: regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`)}}
}

func newReq(t *testing.T, method, target, body string) *http.Request {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, target, r)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestBlock(t *testing.T) {
	key := fakeKey(t)
	cases := map[string]func() *http.Request{
		"body":          func() *http.Request { return newReq(t, "POST", "http://a.test/x", `{"k":"`+key+`"}`) },
		"query":         func() *http.Request { return newReq(t, "GET", "http://a.test/x?k="+key, "") },
		"encoded query": func() *http.Request { return newReq(t, "GET", "http://a.test/x?k="+url.QueryEscape(key+"/"), "") },
		"path":          func() *http.Request { return newReq(t, "GET", "http://a.test/"+key, "") },
		"header": func() *http.Request {
			r := newReq(t, "GET", "http://a.test/", "")
			r.Header.Set("X-Note", key)
			return r
		},
		"header name": func() *http.Request {
			r := newReq(t, "GET", "http://a.test/", "")
			r.Header[key] = []string{"value"}
			return r
		},
		"userinfo": func() *http.Request { return newReq(t, "GET", "http://u:"+key+"@a.test/", "") },
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := Request(mk(), pats("block"), true)
			if err != nil || res.Blocked != "key" {
				t.Fatalf("want block, got %+v, %v", res, err)
			}
		})
	}
}

func TestBodyIgnoredWithoutBodyScan(t *testing.T) {
	r := newReq(t, "POST", "http://a.test/x", fakeKey(t))
	res, err := Request(r, pats("block"), false)
	if err != nil || res.Blocked != "" {
		t.Fatalf("body should not be scanned: %+v %v", res, err)
	}
}

func TestRedact(t *testing.T) {
	key := fakeKey(t)
	r := newReq(t, "POST", "http://a.test/x?k="+key, `{"k":"`+key+`"}`)
	r.Header.Set("X-Note", "token "+key)
	res, err := Request(r, pats("redact"), true)
	if err != nil || res.Blocked != "" || len(res.Redacted) != 1 {
		t.Fatalf("want redaction, got %+v %v", res, err)
	}
	b, _ := io.ReadAll(r.Body)
	all := r.URL.String() + r.Header.Get("X-Note") + string(b)
	if strings.Contains(all, key) {
		t.Fatal("key survived redaction")
	}
	if r.ContentLength != int64(len(b)) {
		t.Fatalf("content length %d does not match body %d", r.ContentLength, len(b))
	}
}

func TestMatchingHeaderNameCannotBeRedactedAndIsBlocked(t *testing.T) {
	key := fakeKey(t)
	r := newReq(t, "GET", "http://a.test/", "")
	r.Header[key] = []string{"value"}
	res, err := Request(r, pats("redact"), true)
	if err != nil || res.Blocked != "key" || len(res.Redacted) != 0 {
		t.Fatalf("want block for unredactable header name, got %+v, %v", res, err)
	}
}

func TestEncodedValueThatCannotBeRedactedIsBlocked(t *testing.T) {
	key := fakeKey(t)
	// Percent-encode every byte so the raw query never contains the key.
	var enc strings.Builder
	for _, c := range []byte(key) {
		enc.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
	}
	r := newReq(t, "GET", "http://a.test/x?k="+enc.String(), "")
	res, err := Request(r, pats("redact"), true)
	if err != nil || res.Blocked != "key" {
		t.Fatalf("want block when redaction cannot remove the value, got %+v %v", res, err)
	}
}

func TestCleanRequestPasses(t *testing.T) {
	r := newReq(t, "POST", "http://a.test/x?q=hello", `{"hello":"world"}`)
	res, err := Request(r, pats("block"), true)
	if err != nil || res.Blocked != "" || res.Redacted != nil {
		t.Fatalf("clean request flagged: %+v %v", res, err)
	}
	b, _ := io.ReadAll(r.Body)
	if string(b) != `{"hello":"world"}` {
		t.Fatalf("body changed: %q", b)
	}
}

func TestOversizeBodyFailsClosed(t *testing.T) {
	r := newReq(t, "POST", "http://a.test/x", strings.Repeat("a", MaxBodyBytes+1))
	if _, err := Request(r, pats("block"), true); err != ErrBodyTooLarge {
		t.Fatalf("want ErrBodyTooLarge, got %v", err)
	}
}
