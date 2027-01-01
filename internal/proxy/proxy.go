// Package proxy is the probe prototype's loopback forward proxy.
//
// It handles plain HTTP requests (checked against the policy, the limits and
// the secret patterns, then forwarded) and CONNECT tunnels (checked against
// the policy and the limits by host and port only; the encrypted contents are
// not inspected). It listens on 127.0.0.1 only and requires a per-session
// token, so other local programs cannot borrow it by accident.
//
// This is a cooperative guard: a program that ignores the proxy settings, or
// opens its own sockets, is not stopped.
package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kdsmith18542/agent-egress-guard/internal/audit"
	"github.com/kdsmith18542/agent-egress-guard/internal/limits"
	"github.com/kdsmith18542/agent-egress-guard/internal/policy"
	"github.com/kdsmith18542/agent-egress-guard/internal/scan"
)

// ProxyUser is the user name in the proxy URL; the password is the session
// token.
const ProxyUser = "egressguard"

// ReasonHeader carries the block reason back to the agent.
const ReasonHeader = "X-Egressguard-Reason"

// Options configure a Server.
type Options struct {
	Policy  *policy.Policy
	Session string
	Token   string
	Log     *audit.Log
	// Dial opens upstream connections. Nil uses a net.Dialer with a timeout.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Now is the clock for limits. Nil means time.Now.
	Now func() time.Time
}

// Server is a running proxy.
type Server struct {
	opts      Options
	limiter   *limits.Limiter
	transport *http.Transport
	ln        net.Listener
	srv       *http.Server
	mu        sync.Mutex // guards closed and tunnels.Add
	closed    bool
	tunnels   sync.WaitGroup
	closing   chan struct{}
	closeOnce sync.Once
}

// Start listens on a random loopback port and serves until Close.
func Start(opts Options) (*Server, error) {
	if opts.Policy == nil || opts.Token == "" {
		return nil, errors.New("proxy: policy and token are required")
	}
	if opts.Dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		opts.Dial = d.DialContext
	}
	l := opts.Policy.Limits
	s := &Server{
		opts: opts,
		limiter: limits.New(limits.Config{
			PerMinute:     l.MaxRequestsPerMinute,
			Total:         l.MaxTotalRequests,
			LoopWindow:    time.Duration(l.LoopWindowSeconds) * time.Second,
			LoopThreshold: l.LoopRepeatThreshold,
			Now:           opts.Now,
		}),
		transport: &http.Transport{
			Proxy:                 nil, // never chain to another proxy from the environment
			DialContext:           opts.Dial,
			MaxIdleConns:          32,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
			DisableCompression:    true,
		},
		closing: make(chan struct{}),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s.ln = ln
	s.srv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = s.srv.Serve(ln) }()
	return s, nil
}

// Addr is the listening address, always on 127.0.0.1.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// URL is the proxy URL with the session token, for HTTP_PROXY and friends.
func (s *Server) URL() *url.URL {
	return &url.URL{Scheme: "http", User: url.UserPassword(ProxyUser, s.opts.Token), Host: s.Addr()}
}

// Close stops the listener, ends open tunnels and waits for them.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		close(s.closing)
		s.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = s.srv.Shutdown(ctx)
		if errors.Is(err, context.DeadlineExceeded) {
			err = s.srv.Close()
		}
		s.transport.CloseIdleConnections()
		s.tunnels.Wait()
	})
	return err
}

// ServeHTTP implements the proxy.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="egressguard"`)
		http.Error(w, "egressguard: proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	r.Header.Del("Proxy-Authorization")
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handleHTTP(w, r)
}

func (s *Server) authorized(r *http.Request) bool {
	const prefix = "Basic "
	h := r.Header.Get("Proxy-Authorization")
	if !strings.HasPrefix(h, prefix) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(h[len(prefix):])
	if err != nil {
		return false
	}
	want := ProxyUser + ":" + s.opts.Token
	return subtle.ConstantTimeCompare(raw, []byte(want)) == 1
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	rec := audit.Record{Session: s.opts.Session, Kind: "http", Method: r.Method}
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		rec.Decision, rec.Reason = "error", "not an absolute http:// proxy request"
		s.deny(w, &rec, http.StatusBadRequest, rec.Reason)
		return
	}
	host, port, err := splitHostPort(r.URL.Host, 80)
	if err != nil {
		rec.Decision, rec.Rule, rec.Reason = "deny", "invalid-host", err.Error()
		s.deny(w, &rec, http.StatusForbidden, rec.Reason)
		return
	}
	rec.Host, rec.Port, rec.Path = s.scrub(host), port, s.scrub(r.URL.Path)

	d := s.opts.Policy.Decide("http", host, port)
	rec.Rule = d.Rule
	if !d.Allowed {
		rec.Decision, rec.Reason = "deny", d.Reason
		s.deny(w, &rec, http.StatusForbidden, d.Reason)
		return
	}

	// Scan before the loop fingerprint is taken, so a blocked secret does not
	// need to be read twice and the fingerprint covers what would be sent.
	res, err := scan.Request(r, s.opts.Policy.Patterns(), s.opts.Policy.Redaction.BodyScan)
	if err != nil {
		rec.Decision, rec.Rule = "secret", "body_scan"
		rec.Reason = "request body could not be scanned"
		if errors.Is(err, scan.ErrBodyTooLarge) {
			rec.Reason = fmt.Sprintf("request body is larger than %d bytes and cannot be scanned", scan.MaxBodyBytes)
		}
		s.deny(w, &rec, http.StatusForbidden, rec.Reason)
		return
	}
	if res.Blocked != "" {
		rec.Decision, rec.Rule = "secret", "pattern:"+res.Blocked
		rec.Reason = "outbound request matched secret pattern " + res.Blocked
		s.deny(w, &rec, http.StatusForbidden, rec.Reason)
		return
	}
	rec.Redacted = res.Redacted

	body, err := peekBody(r)
	if err != nil {
		rec.Decision, rec.Reason = "error", "could not read request body"
		s.deny(w, &rec, http.StatusBadRequest, rec.Reason)
		return
	}
	if lim := s.limiter.Admit(fingerprint(r, body)); !lim.OK {
		rec.Decision, rec.Rule, rec.Reason = "limit", lim.Rule, lim.Reason
		s.deny(w, &rec, http.StatusTooManyRequests, lim.Reason)
		return
	}

	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL.User = nil
	out.Host = r.URL.Host // the Host header names the host the policy checked
	// Trailers are sent after the body and were not part of the scanned
	// headers; do not forward them.
	out.Trailer = nil
	removeHopHeaders(out.Header)
	resp, err := s.transport.RoundTrip(out)
	if err != nil {
		rec.Decision, rec.Reason = "error", "upstream request failed"
		s.deny(w, &rec, http.StatusBadGateway, rec.Reason)
		return
	}
	defer resp.Body.Close()
	removeHopHeaders(resp.Header)
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	// A response without a length may be a stream (for example server-sent
	// events from a local model server). Flush it as data arrives, so it is not
	// held back until it ends.
	var dst io.Writer = w
	if resp.ContentLength < 0 {
		fw := flushWriter{w: w, rc: http.NewResponseController(w)}
		_ = fw.rc.Flush()
		dst = fw
	}
	n, _ := io.Copy(dst, resp.Body)
	rec.Decision, rec.Reason = "allow", d.Reason
	rec.Status, rec.BytesIn, rec.BytesOut = resp.StatusCode, n, int64(len(body))
	s.opts.Log.Write(rec)
}

// flushWriter sends each write to the client right away.
type flushWriter struct {
	w  io.Writer
	rc *http.ResponseController
}

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if err == nil {
		err = f.rc.Flush()
	}
	return n, err
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	rec := audit.Record{Session: s.opts.Session, Kind: "connect", Method: r.Method, Uninspected: true}
	host, port, err := splitHostPort(r.Host, 0)
	if err != nil {
		rec.Decision, rec.Rule, rec.Reason = "deny", "invalid-host", err.Error()
		s.deny(w, &rec, http.StatusForbidden, rec.Reason)
		return
	}
	rec.Host, rec.Port = s.scrub(host), port

	d := s.opts.Policy.Decide("https", host, port)
	rec.Rule = d.Rule
	if !d.Allowed {
		rec.Decision, rec.Reason = "deny", d.Reason
		s.deny(w, &rec, http.StatusForbidden, d.Reason)
		return
	}
	// The tunnel contents are encrypted, but the host name is not. Stop a
	// secret smuggled into a subdomain of a wildcard rule.
	for _, p := range s.opts.Policy.Patterns() {
		if p.Action == "block" && p.Re.MatchString(host) {
			rec.Decision, rec.Rule = "secret", "pattern:"+p.Name
			rec.Reason = "host name matched secret pattern " + p.Name
			s.deny(w, &rec, http.StatusForbidden, rec.Reason)
			return
		}
	}
	// Tunnels are not loop-checked: the prototype cannot see what goes
	// through them, and clients reuse them for many different requests.
	if lim := s.limiter.Admit(""); !lim.OK {
		rec.Decision, rec.Rule, rec.Reason = "limit", lim.Rule, lim.Reason
		s.deny(w, &rec, http.StatusTooManyRequests, lim.Reason)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		rec.Decision, rec.Reason = "error", "connection cannot be tunneled"
		s.deny(w, &rec, http.StatusInternalServerError, rec.Reason)
		return
	}
	upstream, err := s.opts.Dial(r.Context(), "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		rec.Decision, rec.Reason = "error", "upstream connection failed"
		s.deny(w, &rec, http.StatusBadGateway, rec.Reason)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		client.Close()
		upstream.Close()
		return
	}
	rec.Decision, rec.Reason, rec.Status = "allow", d.Reason, http.StatusOK

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		client.Close()
		upstream.Close()
		return
	}
	s.tunnels.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.tunnels.Done()
		rec.BytesOut, rec.BytesIn = s.splice(client, buf.Reader, upstream)
		s.opts.Log.Write(rec)
	}()
}

// splice copies both ways until either side closes or the server shuts down.
func (s *Server) splice(client net.Conn, buf io.Reader, upstream net.Conn) (out, in int64) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		out, _ = io.Copy(upstream, buf) // buf drains anything already read, then the conn
		closeWrite(upstream)
	}()
	go func() {
		defer wg.Done()
		in, _ = io.Copy(client, upstream)
		closeWrite(client)
	}()
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-s.closing:
	}
	client.Close()
	upstream.Close()
	<-done
	return out, in
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

func (s *Server) deny(w http.ResponseWriter, rec *audit.Record, status int, reason string) {
	rec.Status = status
	s.opts.Log.Write(*rec)
	w.Header().Set(ReasonHeader, reason)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Connection", "close")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "egressguard: blocked: %s\n", reason)
}

// scrub replaces any secret-pattern match in text bound for the log.
func (s *Server) scrub(text string) string {
	for _, p := range s.opts.Policy.LogPatterns() {
		text = p.Re.ReplaceAllString(text, "[REDACTED:"+p.Name+"]")
	}
	return text
}

func splitHostPort(hostport string, defaultPort int) (string, int, error) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		if defaultPort == 0 {
			return "", 0, errors.New("missing port")
		}
		host, portStr = hostport, strconv.Itoa(defaultPort)
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("invalid port")
	}
	h, err := policy.NormalizeHost(host)
	if err != nil {
		return "", 0, err
	}
	return h, port, nil
}

// peekBody reads the (already scanned, size-checked) body for the loop
// fingerprint and puts it back. Bodies that were not scanned are capped.
func peekBody(r *http.Request) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, scan.MaxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	rest := r.Body
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(b), rest), rest}
	return b, nil
}

// fingerprint identifies "the same request" for loop detection. It hashes
// the query and body so their contents never reach the log or memory dumps
// in clear.
func fingerprint(r *http.Request, body []byte) string {
	h := sha256.New()
	for _, part := range []string{r.Method, r.URL.Host, r.URL.Path, r.URL.RawQuery} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func removeHopHeaders(h http.Header) {
	for _, f := range h.Values("Connection") {
		for _, name := range strings.Split(f, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopHeaders {
		h.Del(name)
	}
}
