package scan

import (
	"crypto/rand"
	"crypto/sha256"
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

func fuzzSecret(data []byte) string {
	sum := sha256.Sum256(data)
	return "sk-fuzz-" + hex.EncodeToString(sum[:8])
}

func fuzzRequest(t *testing.T, mode uint8, secret string) *http.Request {
	t.Helper()
	switch mode % 8 {
	case 0:
		return newReq(t, "GET", "http://a.test/"+secret, "")
	case 1:
		return newReq(t, "GET", "http://a.test/x?q="+secret, "")
	case 2:
		var enc strings.Builder
		for i := 0; i < len(secret); i++ {
			enc.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{secret[i]})))
		}
		return newReq(t, "GET", "http://a.test/x?q="+enc.String(), "")
	case 3:
		r := newReq(t, "GET", "http://a.test/x", "")
		r.Header.Set("X-Note", "token "+secret)
		return r
	case 4:
		r := newReq(t, "GET", "http://a.test/x", "")
		r.Header[secret] = []string{"value"}
		return r
	case 5:
		return newReq(t, "POST", "http://a.test/x", `{"k":"`+secret+`"}`)
	case 6:
		return newReq(t, "GET", "http://u:"+secret+"@a.test/", "")
	default:
		r := newReq(t, "GET", "http://a.test/x", "")
		r.Header.Set("Authorization", "Bearer "+secret)
		return r
	}
}

func resultLeaksSecret(res Result, secret string) bool {
	return strings.Contains(res.Blocked, secret) ||
		strings.Contains(strings.Join(res.Redacted, ","), secret)
}

func requestContainsSecret(t *testing.T, r *http.Request, secret string) bool {
	t.Helper()
	raw := r.URL.String()
	if strings.Contains(raw, secret) {
		return true
	}
	if unescaped, err := url.PathUnescape(raw); err == nil && strings.Contains(unescaped, secret) {
		return true
	}
	if unescaped, err := url.QueryUnescape(raw); err == nil && strings.Contains(unescaped, secret) {
		return true
	}
	for name, values := range r.Header {
		if strings.Contains(name, secret) {
			return true
		}
		for _, value := range values {
			if strings.Contains(value, secret) {
				return true
			}
		}
	}
	if r.Body != nil {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), secret) {
			return true
		}
	}
	return false
}

func FuzzRequest(f *testing.F) {
	for mode := uint8(0); mode < 8; mode++ {
		f.Add(mode, []byte("seed"))
	}
	f.Add(uint8(255), []byte{})
	secretRe := regexp.MustCompile(`sk-fuzz-[0-9a-f]{16}`)
	blockAndRedact := []policy.CompiledPattern{
		{Name: "redact", Action: "redact", Re: secretRe},
		{Name: "block", Action: "block", Re: secretRe},
	}
	redactOnly := []policy.CompiledPattern{
		{Name: "redact", Action: "redact", Re: secretRe},
	}
	f.Fuzz(func(t *testing.T, mode uint8, data []byte) {
		secret := fuzzSecret(data)

		r1 := fuzzRequest(t, mode, secret)
		res1, err := Request(r1, blockAndRedact, true)
		if err != nil {
			t.Fatalf("block scan error: %v", err)
		}
		if res1.Blocked != "block" || len(res1.Redacted) != 0 {
			t.Fatalf("block-before-redact failed: %+v", res1)
		}
		if resultLeaksSecret(res1, secret) {
			t.Fatal("secret appeared in block scan result")
		}

		r2 := fuzzRequest(t, mode, secret)
		res2, err := Request(r2, redactOnly, true)
		if err != nil {
			t.Fatalf("redact scan error: %v", err)
		}
		if resultLeaksSecret(res2, secret) {
			t.Fatal("secret appeared in redact scan result")
		}
		if res2.Blocked != "" {
			if res2.Blocked != "redact" || len(res2.Redacted) != 0 {
				t.Fatalf("unexpected fail-closed result: %+v", res2)
			}
			return
		}
		if len(res2.Redacted) == 0 {
			t.Fatal("secret matched but neither redacted nor blocked")
		}
		if requestContainsSecret(t, r2, secret) {
			t.Fatal("secret survived redaction")
		}
	})
}
