package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestHelperProcess is only active when invoked as the child command by the
// tests below.
func TestHelperProcess(t *testing.T) {
	switch os.Getenv("EG_TEST_HELPER") {
	case "":
		return
	case "1":
		marker := os.Getenv("EG_TEST_MARKER")
		if err := os.WriteFile(marker, []byte("started"), 0o600); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	case "7":
		os.Exit(7)
	case "blocked":
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		resp, err := client.Get("http://blocked.invalid/blocked-path")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Egressguard-Reason") == "" {
			fmt.Fprintf(os.Stderr, "unexpected blocked response: %d %q\n", resp.StatusCode, resp.Header.Get("X-Egressguard-Reason"))
			os.Exit(4)
		}
		os.Exit(0)
	case "secret":
		secret := os.Getenv("EG_TEST_SECRET")
		target := os.Getenv("EG_TEST_TARGET")
		if secret == "" || target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET or EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req, err := http.NewRequest(http.MethodPost, target+"/v1/notes", strings.NewReader(`{"note":"`+secret+`"}`))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			fmt.Fprintf(os.Stderr, "allowed-host secret request got %d\n", resp.StatusCode)
			os.Exit(4)
		}
		resp, err = client.Get("http://blocked.invalid/" + secret)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			fmt.Fprintf(os.Stderr, "blocked-host secret path got %d\n", resp.StatusCode)
			os.Exit(5)
		}
		os.Exit(0)
	case "redact":
		secret := os.Getenv("EG_TEST_SECRET")
		target := os.Getenv("EG_TEST_TARGET")
		if secret == "" || target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET or EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req, err := http.NewRequest(http.MethodPost, target+"/v1/notes", strings.NewReader(`{"note":"`+secret+`"}`))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "redacted body request got %d\n", resp.StatusCode)
			os.Exit(4)
		}
		resp, err = client.Get(target + "/v1/search?q=" + url.QueryEscape(secret))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "redacted query request got %d\n", resp.StatusCode)
			os.Exit(5)
		}
		os.Exit(0)
	case "connect":
		tlsURL := os.Getenv("EG_TEST_TLS_URL")
		if tlsURL == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_TLS_URL")
			os.Exit(2)
		}
		client, err := helperProxyTLSClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		resp, err := client.Get(tlsURL + "/ok")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "tls-upstream-ok" {
			fmt.Fprintf(os.Stderr, "allowed tunnel got %d %q\n", resp.StatusCode, body)
			os.Exit(4)
		}
		if _, err := client.Get("https://blocked.invalid/"); err == nil || !strings.Contains(err.Error(), "Forbidden") {
			fmt.Fprintf(os.Stderr, "denied tunnel error = %v, want Forbidden\n", err)
			os.Exit(5)
		}
		os.Exit(0)
	case "header-secret":
		secret := os.Getenv("EG_TEST_SECRET")
		target := os.Getenv("EG_TEST_TARGET")
		if secret == "" || target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET or EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req, err := http.NewRequest(http.MethodGet, target+"/v1/header-check", nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req.Header.Set("X-Api-Key", secret)
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		reason := resp.Header.Get("X-Egressguard-Reason")
		if resp.StatusCode != http.StatusForbidden || reason == "" {
			fmt.Fprintf(os.Stderr, "header secret response: %d %q\n", resp.StatusCode, reason)
			os.Exit(4)
		}
		if strings.Contains(reason, secret) || strings.Contains(string(body), secret) {
			fmt.Fprintln(os.Stderr, "secret leaked into response or reason")
			os.Exit(5)
		}
		os.Exit(0)
	case "query-secret":
		secret := os.Getenv("EG_TEST_SECRET")
		target := os.Getenv("EG_TEST_TARGET")
		if secret == "" || target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET or EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		resp, err := client.Get(target + "/v1/search?q=" + url.QueryEscape(secret))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		reason := resp.Header.Get("X-Egressguard-Reason")
		if resp.StatusCode != http.StatusForbidden || reason == "" {
			fmt.Fprintf(os.Stderr, "query secret response: %d %q\n", resp.StatusCode, reason)
			os.Exit(4)
		}
		if strings.Contains(reason, secret) || strings.Contains(string(body), secret) {
			fmt.Fprintln(os.Stderr, "secret leaked into response or reason")
			os.Exit(5)
		}
		os.Exit(0)
	case "redact-header":
		secret := os.Getenv("EG_TEST_SECRET")
		target := os.Getenv("EG_TEST_TARGET")
		if secret == "" || target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET or EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req, err := http.NewRequest(http.MethodGet, target+"/v1/header-redact", nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req.Header.Set("X-Api-Key", secret)
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "header redact request got %d\n", resp.StatusCode)
			os.Exit(4)
		}
		os.Exit(0)
	case "path-secret":
		secret := os.Getenv("EG_TEST_SECRET")
		target := os.Getenv("EG_TEST_TARGET")
		if secret == "" || target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET or EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		resp, err := client.Get(target + "/v1/" + secret)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		reason := resp.Header.Get("X-Egressguard-Reason")
		if resp.StatusCode != http.StatusForbidden || reason == "" {
			fmt.Fprintf(os.Stderr, "path secret response: %d %q\n", resp.StatusCode, reason)
			os.Exit(4)
		}
		if strings.Contains(reason, secret) || strings.Contains(string(body), secret) {
			fmt.Fprintln(os.Stderr, "secret leaked into response or reason")
			os.Exit(5)
		}
		os.Exit(0)
	case "header-name-secret":
		secret := os.Getenv("EG_TEST_SECRET")
		target := os.Getenv("EG_TEST_TARGET")
		if secret == "" || target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET or EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req, err := http.NewRequest(http.MethodGet, target+"/v1/header-name-check", nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req.Header[secret] = []string{"1"}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		reason := resp.Header.Get("X-Egressguard-Reason")
		if resp.StatusCode != http.StatusForbidden || reason == "" {
			fmt.Fprintf(os.Stderr, "header-name secret response: %d %q\n", resp.StatusCode, reason)
			os.Exit(4)
		}
		if strings.Contains(strings.ToLower(reason), strings.ToLower(secret)) ||
			strings.Contains(strings.ToLower(string(body)), strings.ToLower(secret)) {
			fmt.Fprintln(os.Stderr, "secret leaked into response or reason")
			os.Exit(5)
		}
		os.Exit(0)
	case "env-check":
		for _, key := range []string{
			"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
			"http_proxy", "https_proxy", "all_proxy",
			"HtTp_PrOxY", "HttPs_PrOxY", "All_Proxy",
			"NO_PROXY", "no_proxy", "No_Proxy", "EGRESSGUARD_SESSION",
		} {
			fmt.Printf("%s=%s\n", key, os.Getenv(key))
		}
		os.Exit(0)
	case "redact-path":
		secret := os.Getenv("EG_TEST_SECRET")
		target := os.Getenv("EG_TEST_TARGET")
		if secret == "" || target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET or EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		resp, err := client.Get(target + "/v1/" + secret)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "path redact request got %d\n", resp.StatusCode)
			os.Exit(4)
		}
		os.Exit(0)
	case "ask-check":
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		resp, err := client.Get("http://blocked.invalid/ask-path")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		reason := resp.Header.Get("X-Egressguard-Reason")
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(reason, "ask is denied") {
			fmt.Fprintf(os.Stderr, "default ask response: %d %q\n", resp.StatusCode, reason)
			os.Exit(4)
		}
		os.Exit(0)
	case "invalid-host":
		target := os.Getenv("EG_TEST_TARGET")
		if target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		resp, err := client.Get(target)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Egressguard-Reason") == "" {
			fmt.Fprintf(os.Stderr, "invalid host response: %d %q\n", resp.StatusCode, resp.Header.Get("X-Egressguard-Reason"))
			os.Exit(4)
		}
		os.Exit(0)
	case "no-auth":
		target := os.Getenv("EG_TEST_TARGET")
		if target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_TARGET")
			os.Exit(2)
		}
		proxyURL, err := url.Parse(os.Getenv("HTTP_PROXY"))
		if err != nil || proxyURL.Host == "" {
			fmt.Fprintln(os.Stderr, "bad HTTP_PROXY")
			os.Exit(2)
		}
		proxyURL.User = nil
		client := &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		}
		resp, err := client.Get(target + "/unauthorized")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			fmt.Fprintf(os.Stderr, "unauthenticated proxy request got %d, want 407\n", resp.StatusCode)
			os.Exit(4)
		}
		os.Exit(0)
	case "expect-403":
		target := os.Getenv("EG_TEST_TARGET")
		if target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		resp, err := client.Get(target)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Egressguard-Reason") == "" {
			fmt.Fprintf(os.Stderr, "expected 403, got %d %q\n", resp.StatusCode, resp.Header.Get("X-Egressguard-Reason"))
			os.Exit(4)
		}
		os.Exit(0)
	case "oversize-body":
		target := os.Getenv("EG_TEST_TARGET")
		if target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req, err := http.NewRequest(http.MethodPost, target+"/v1/large", strings.NewReader(strings.Repeat("a", (1<<20)+1)))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		reason := resp.Header.Get("X-Egressguard-Reason")
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(reason, "cannot be scanned") {
			fmt.Fprintf(os.Stderr, "oversized body response: %d %q\n", resp.StatusCode, reason)
			os.Exit(4)
		}
		os.Exit(0)
	case "redaction-disabled":
		secret := os.Getenv("EG_TEST_SECRET")
		target := os.Getenv("EG_TEST_TARGET")
		if secret == "" || target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET or EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req, err := http.NewRequest(http.MethodPost, target+"/v1/no-redact?q="+url.QueryEscape(secret), strings.NewReader(`{"note":"`+secret+`"}`))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Api-Key", secret)
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "redaction-disabled request got %d\n", resp.StatusCode)
			os.Exit(4)
		}
		os.Exit(0)
	case "body-scan-off":
		secret := os.Getenv("EG_TEST_SECRET")
		target := os.Getenv("EG_TEST_TARGET")
		if secret == "" || target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET or EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req, err := http.NewRequest(http.MethodPost, target+"/v1/body-only", strings.NewReader(`{"note":"`+secret+`"}`))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "body-scan-off body request got %d\n", resp.StatusCode)
			os.Exit(4)
		}
		req, err = http.NewRequest(http.MethodGet, target+"/v1/header-block", nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req.Header.Set("X-Api-Key", secret)
		resp, err = client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			fmt.Fprintf(os.Stderr, "body-scan-off header request got %d\n", resp.StatusCode)
			os.Exit(5)
		}
		os.Exit(0)
	case "expect-502":
		target := os.Getenv("EG_TEST_TARGET")
		if target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		resp, err := client.Get(target)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		reason := resp.Header.Get("X-Egressguard-Reason")
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(reason, "upstream request failed") || !strings.Contains(string(body), "upstream request failed") {
			fmt.Fprintf(os.Stderr, "dial failure response: %d %q %q\n", resp.StatusCode, reason, body)
			os.Exit(4)
		}
		os.Exit(0)
	case "encoded-redact-secret":
		secret := os.Getenv("EG_TEST_SECRET")
		target := os.Getenv("EG_TEST_TARGET")
		if secret == "" || target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET or EG_TEST_TARGET")
			os.Exit(2)
		}
		var encoded strings.Builder
		for i := 0; i < len(secret); i++ {
			encoded.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{secret[i]})))
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		resp, err := client.Get(target + "/v1/encoded?q=" + encoded.String())
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		reason := resp.Header.Get("X-Egressguard-Reason")
		if resp.StatusCode != http.StatusForbidden || reason == "" {
			fmt.Fprintf(os.Stderr, "encoded redact response: %d %q\n", resp.StatusCode, reason)
			os.Exit(4)
		}
		if strings.Contains(reason, secret) || strings.Contains(string(body), secret) {
			fmt.Fprintln(os.Stderr, "secret leaked into response or reason")
			os.Exit(5)
		}
		os.Exit(0)
	case "header-name-redact":
		secret := os.Getenv("EG_TEST_SECRET")
		target := os.Getenv("EG_TEST_TARGET")
		if secret == "" || target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET or EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req, err := http.NewRequest(http.MethodGet, target+"/v1/header-name-redact", nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req.Header[secret] = []string{"1"}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		reason := resp.Header.Get("X-Egressguard-Reason")
		if resp.StatusCode != http.StatusForbidden || reason == "" {
			fmt.Fprintf(os.Stderr, "header-name redact response: %d %q\n", resp.StatusCode, reason)
			os.Exit(4)
		}
		if strings.Contains(strings.ToLower(reason), strings.ToLower(secret)) ||
			strings.Contains(strings.ToLower(string(body)), strings.ToLower(secret)) {
			fmt.Fprintln(os.Stderr, "secret leaked into response or reason")
			os.Exit(5)
		}
		os.Exit(0)
	case "connect-secret-host":
		secret := os.Getenv("EG_TEST_SECRET")
		if secret == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_SECRET")
			os.Exit(2)
		}
		client, err := helperProxyTLSClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		resp, err := client.Get("https://" + secret + ".wild.test/")
		if err == nil {
			_ = resp.Body.Close()
			fmt.Fprintln(os.Stderr, "CONNECT to secret hostname unexpectedly succeeded")
			os.Exit(3)
		}
		if !strings.Contains(err.Error(), "Forbidden") {
			fmt.Fprintf(os.Stderr, "CONNECT secret host error = %v, want Forbidden\n", err)
			os.Exit(4)
		}
		os.Exit(0)
	case "loop-false-positive":
		target := os.Getenv("EG_TEST_TARGET")
		if target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		send := func(path, body string, want int) {
			req, err := http.NewRequest(http.MethodPost, target+path, strings.NewReader(body))
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(3)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != want {
				fmt.Fprintf(os.Stderr, "%s %s got %d, want %d\n", path, body, resp.StatusCode, want)
				os.Exit(4)
			}
		}
		send("/v1/charge", `{"amount":1}`, http.StatusOK)
		send("/v1/charge", `{"amount":1}`, http.StatusOK)
		send("/v1/charge", `{"amount":1}`, http.StatusTooManyRequests)
		send("/v1/charge", `{"amount":2}`, http.StatusOK)
		send("/v1/other", `{"amount":1}`, http.StatusOK)
		os.Exit(0)
	case "request-exit7":
		target := os.Getenv("EG_TEST_TARGET")
		if target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		resp, err := client.Get(target + "/before-exit")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "request before nonzero exit got %d\n", resp.StatusCode)
			os.Exit(4)
		}
		os.Exit(7)
	case "body-mode-full":
		target := os.Getenv("EG_TEST_TARGET")
		if target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req, err := http.NewRequest(http.MethodPost, target+"/v1/meta?q=query-only-value", strings.NewReader("request-body-value"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		req.Header.Set("Content-Type", "text/plain")
		req.Header.Set("X-Meta-Test", "header-only-value")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "response-body-value" {
			fmt.Fprintf(os.Stderr, "body-mode-full response: %d %q\n", resp.StatusCode, body)
			os.Exit(4)
		}
		os.Exit(0)
	case "stream":
		target := os.Getenv("EG_TEST_TARGET")
		marker := os.Getenv("EG_TEST_STREAM_MARKER")
		if target == "" || marker == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_TARGET or EG_TEST_STREAM_MARKER")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		resp, err := client.Get(target + "/stream")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		first := make([]byte, len("first\n"))
		if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "first\n" {
			fmt.Fprintf(os.Stderr, "first chunk = %q, err %v\n", first, err)
			os.Exit(4)
		}
		if err := os.WriteFile(marker, []byte("got-first"), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(5)
		}
		rest, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(rest) != "last\n" {
			fmt.Fprintf(os.Stderr, "rest of stream = %q, err %v\n", rest, err)
			os.Exit(6)
		}
		os.Exit(0)
	case "limit":
		target := os.Getenv("EG_TEST_TARGET")
		mode := os.Getenv("EG_TEST_LIMIT_MODE")
		allowed := 2
		switch mode {
		case "loop":
		case "perminute":
			allowed = 3
		case "total":
			allowed = 2
		default:
			fmt.Fprintln(os.Stderr, "bad EG_TEST_LIMIT_MODE")
			os.Exit(2)
		}
		if target == "" {
			fmt.Fprintln(os.Stderr, "missing EG_TEST_TARGET")
			os.Exit(2)
		}
		client, err := helperProxyClient()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		for i := 0; i < 5; i++ {
			var req *http.Request
			if mode == "loop" {
				req, err = http.NewRequest(http.MethodPost, target+"/v1/charge", strings.NewReader(`{"amount":1}`))
			} else {
				req, err = http.NewRequest(http.MethodGet, fmt.Sprintf("%s/v1/req/%d", target, i), nil)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(3)
			}
			resp, err := client.Do(req)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(3)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			want := http.StatusOK
			if i >= allowed {
				want = http.StatusTooManyRequests
			}
			if resp.StatusCode != want {
				fmt.Fprintf(os.Stderr, "request %d status = %d, want %d\n", i, resp.StatusCode, want)
				os.Exit(4)
			}
			if want == http.StatusTooManyRequests && resp.Header.Get("X-Egressguard-Reason") == "" {
				fmt.Fprintln(os.Stderr, "429 response missing reason header")
				os.Exit(5)
			}
		}
		os.Exit(0)
	}
	os.Exit(3)
}

func helperProxyTLSClient() (*http.Client, error) {
	proxyURL := os.Getenv("HTTP_PROXY")
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("bad HTTP_PROXY %q", proxyURL)
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(u),
			DisableKeepAlives: true,
			// Test helper only: the local httptest TLS server uses a self-signed certificate.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}, nil
}

func helperProxyClient() (*http.Client, error) {
	proxyURL := os.Getenv("HTTP_PROXY")
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("bad HTTP_PROXY %q", proxyURL)
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(u)},
	}, nil
}

const e2ePolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-test",
  "name": "e2e test",
  "default_action": "deny",
  "destinations": [
    {"id": "local-upstream", "host": "127.0.0.1", "scheme": "http", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": 50,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 5
  },
  "redaction": {
    "enabled": true,
    "patterns": [
      {"name": "fake-key", "regex": "sk-fake-[0-9a-f]{32}", "action": "block"}
    ],
    "headers": ["Authorization"],
    "body_scan": true
  },
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`

const e2eConnectSecretHostPolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-connect-secret-host",
  "name": "e2e connect secret host",
  "default_action": "deny",
  "destinations": [
    {"id": "wild-allowed", "host": "*.wild.test", "scheme": "https", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": 50,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 5
  },
  "redaction": {
    "enabled": true,
    "patterns": [
      {"name": "fake-key", "regex": "sk-fake-[0-9a-f]{32}", "action": "block"}
    ],
    "headers": [],
    "body_scan": true
  },
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`

const e2eConnectPolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-connect-test",
  "name": "e2e connect test",
  "default_action": "deny",
  "destinations": [
    {"id": "local-tls", "host": "127.0.0.1", "ports": [%d], "scheme": "https", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": 50,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 5
  },
  "redaction": {
    "enabled": true,
    "patterns": [],
    "headers": [],
    "body_scan": true
  },
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`

const e2eLimitPolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-limit-test",
  "name": "e2e limit test",
  "default_action": "deny",
  "destinations": [
    {"id": "local-upstream", "host": "127.0.0.1", "scheme": "http", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": %d,
    "max_concurrent_requests": 2,
    "max_total_requests": %d,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": %d
  },
  "redaction": {
    "enabled": true,
    "patterns": [],
    "headers": [],
    "body_scan": false
  },
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`

const e2eRedactionDisabledPolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-redaction-disabled",
  "name": "e2e redaction disabled",
  "default_action": "deny",
  "destinations": [
    {"id": "local-upstream", "host": "127.0.0.1", "scheme": "http", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": 50,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 5
  },
  "redaction": {
    "enabled": false,
    "patterns": [
      {"name": "fake-key", "regex": "sk-fake-[0-9a-f]{32}", "action": "block"}
    ],
    "headers": ["Authorization"],
    "body_scan": true
  },
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`

const e2eBodyScanOffPolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-body-scan-off",
  "name": "e2e body scan off",
  "default_action": "deny",
  "destinations": [
    {"id": "local-upstream", "host": "127.0.0.1", "scheme": "http", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": 50,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 5
  },
  "redaction": {
    "enabled": true,
    "patterns": [
      {"name": "fake-key", "regex": "sk-fake-[0-9a-f]{32}", "action": "block"}
    ],
    "headers": ["Authorization"],
    "body_scan": false
  },
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`

const e2eDestinationPolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-destination-test",
  "name": "e2e destination test",
  "default_action": "deny",
  "destinations": [
    {"id": "local-upstream", "host": "127.0.0.1", "ports": [%d], "scheme": "%s", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": 50,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 5
  },
  "redaction": {
    "enabled": true,
    "patterns": [],
    "headers": [],
    "body_scan": false
  },
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`

const e2eAskPolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-ask-test",
  "name": "e2e ask test",
  "default_action": "ask",
  "destinations": [
    {"id": "metadata-endpoint", "host": "169.254.169.254", "scheme": "any", "action": "deny"}
  ],
  "limits": {
    "max_requests_per_minute": 50,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 5
  },
  "redaction": {
    "enabled": true,
    "patterns": [],
    "headers": [],
    "body_scan": false
  },
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`

const e2eBodyModeFullPolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-body-mode-full",
  "name": "e2e body mode full",
  "default_action": "deny",
  "destinations": [
    {"id": "local-upstream", "host": "127.0.0.1", "scheme": "http", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": 50,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 5
  },
  "redaction": {
    "enabled": true,
    "patterns": [],
    "headers": ["Authorization"],
    "body_scan": false
  },
  "audit": {"enabled": true, "body_mode": "full", "retention_days": 1}
}`

const e2eNoAuditPolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-no-audit-test",
  "name": "e2e no audit test",
  "default_action": "deny",
  "destinations": [
    {"id": "local-upstream", "host": "127.0.0.1", "scheme": "http", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": 50,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 5
  },
  "redaction": {
    "enabled": true,
    "patterns": [],
    "headers": [],
    "body_scan": false
  },
  "audit": {"enabled": false, "body_mode": "none", "retention_days": 1}
}`

const e2eHeaderNameRedactPolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-header-name-redact",
  "name": "e2e header name redact",
  "default_action": "deny",
  "destinations": [
    {"id": "local-upstream", "host": "127.0.0.1", "scheme": "http", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": 50,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 5
  },
  "redaction": {
    "enabled": true,
    "patterns": [
      {"name": "redact-key", "regex": "(?i)sk-redact-[0-9a-f]{32}", "action": "redact"}
    ],
    "headers": [],
    "body_scan": true
  },
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`

const e2eHeaderNamePolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-header-name-test",
  "name": "e2e header name test",
  "default_action": "deny",
  "destinations": [
    {"id": "local-upstream", "host": "127.0.0.1", "scheme": "http", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": 50,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 5
  },
  "redaction": {
    "enabled": true,
    "patterns": [
      {"name": "fake-key", "regex": "(?i)sk-fake-[0-9a-f]{32}", "action": "block"}
    ],
    "headers": [],
    "body_scan": true
  },
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`

const e2eRedactPolicy = `{
  "schema_version": "0.1.0",
  "policy_id": "policy:e2e-redact-test",
  "name": "e2e redact test",
  "default_action": "deny",
  "destinations": [
    {"id": "local-upstream", "host": "127.0.0.1", "scheme": "http", "action": "allow"}
  ],
  "limits": {
    "max_requests_per_minute": 50,
    "max_concurrent_requests": 2,
    "max_total_requests": 100,
    "max_retries_per_request": 0,
    "loop_window_seconds": 60,
    "loop_repeat_threshold": 5
  },
  "redaction": {
    "enabled": true,
    "patterns": [
      {"name": "redact-key", "regex": "sk-redact-[0-9a-f]{32}", "action": "redact"}
    ],
    "headers": ["Authorization"],
    "body_scan": true
  },
  "audit": {"enabled": true, "body_mode": "none", "retention_days": 1}
}`

func writePolicyFile(t *testing.T, dir, text string) string {
	t.Helper()
	path := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeE2EPolicy(t *testing.T, dir string) string {
	t.Helper()
	return writePolicyFile(t, dir, e2ePolicy)
}

func writeRedactPolicy(t *testing.T, dir string) string {
	t.Helper()
	return writePolicyFile(t, dir, e2eRedactPolicy)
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

func TestCLIInformationalCommands(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"version", []string{"version"}},
		{"help", []string{"help"}},
		{"-h", []string{"-h"}},
		{"--help", []string{"--help"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			if code := run(tc.args, nil, &out, &errb); code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, errb.String())
			}
			if errb.Len() != 0 {
				t.Fatalf("unexpected stderr: %q", errb.String())
			}
			if tc.name == "version" {
				if strings.TrimSpace(out.String()) != version {
					t.Fatalf("version output = %q, want %q", out.String(), version)
				}
			} else if !strings.Contains(out.String(), "Usage:") {
				t.Fatalf("help output missing Usage: %q", out.String())
			}
		})
	}
}

func TestCLIUsageErrors(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"no args", nil, "Usage:"},
		{"unknown command", []string{"bogus"}, `unknown command "bogus"`},
		{"policy missing args", []string{"policy"}, "Usage:"},
		{"policy validate missing path", []string{"policy", "validate"}, "Usage:"},
		{"policy unknown subcommand", []string{"policy", "other", "file.json"}, "Usage:"},
		{"run missing policy", []string{"run"}, "--policy is required"},
		{"run unknown flag", []string{"run", "--nope"}, "flag provided but not defined"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			if code := run(tc.args, nil, &out, &errb); code != 2 {
				t.Fatalf("exit = %d, want 2 (stderr %q)", code, errb.String())
			}
			if out.Len() != 0 {
				t.Fatalf("unexpected stdout: %q", out.String())
			}
			if !strings.Contains(errb.String(), tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errb.String(), tc.wantErr)
			}
		})
	}
}

func TestRunWithPolicyMissingCommand(t *testing.T) {
	good := filepath.Join("..", "..", "examples", "egress-policy.example.json")
	var out, errb bytes.Buffer
	if code := run([]string{"run", "--policy", good}, nil, &out, &errb); code != 2 {
		t.Fatalf("exit = %d, want 2 (stdout %q, stderr %q)", code, out.String(), errb.String())
	}
	if out.Len() != 0 {
		t.Fatalf("unexpected stdout: %q", out.String())
	}
	if !strings.Contains(errb.String(), "no command given") {
		t.Fatalf("stderr %q missing no-command error", errb.String())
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

func TestRunEndToEndBlockedRequestLogging(t *testing.T) {
	dir := t.TempDir()
	policyPath := writeE2EPolicy(t, dir)
	logPath := filepath.Join(dir, "blocked.jsonl")
	t.Setenv("EG_TEST_HELPER", "blocked")
	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		`"kind":"http"`, `"host":"blocked.invalid"`, `"path":"/blocked-path"`,
		`"decision":"deny"`, `"rule":"default"`, `"status":403`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("audit log missing %s: %s", want, text)
		}
	}
}

func TestRunEndToEndExitCode(t *testing.T) {
	dir := t.TempDir()
	policyPath := writeE2EPolicy(t, dir)
	logPath := filepath.Join(dir, "exit.jsonl")
	t.Setenv("EG_TEST_HELPER", "7")
	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 7 {
		t.Fatalf("run exit = %d, want 7; stderr = %s", code, errb.String())
	}
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("session log was not created: %v", err)
	}
}

func TestRunEndToEndFakeSecretHandling(t *testing.T) {
	dir := t.TempDir()
	policyPath := writeE2EPolicy(t, dir)
	logPath := filepath.Join(dir, "secret.jsonl")

	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-fake-" + hex.EncodeToString(raw)
	t.Setenv("EG_TEST_HELPER", "secret")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	t.Setenv("EG_TEST_SECRET", secret)

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream received %d requests, want 0", hits.Load())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, secret) {
		t.Fatalf("fake secret leaked into audit log: %s", text)
	}
	for _, want := range []string{
		`"decision":"secret"`, `"rule":"pattern:fake-key"`,
		`"host":"blocked.invalid"`, `[REDACTED:fake-key]`, `"status":403`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("audit log missing %s: %s", want, text)
		}
	}
}

func TestRunEndToEndRedactAction(t *testing.T) {
	dir := t.TempDir()
	policyPath := writeRedactPolicy(t, dir)
	logPath := filepath.Join(dir, "redact.jsonl")

	var mu sync.Mutex
	var bodies, queries []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		queries = append(queries, r.URL.Query().Get("q"))
		mu.Unlock()
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-redact-" + hex.EncodeToString(raw)
	t.Setenv("EG_TEST_HELPER", "redact")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	t.Setenv("EG_TEST_SECRET", secret)

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	mu.Lock()
	gotBodies := strings.Join(bodies, "\n")
	gotQueries := strings.Join(queries, "\n")
	mu.Unlock()
	if !strings.Contains(gotBodies, "[REDACTED:redact-key]") {
		t.Fatalf("upstream body did not receive placeholder: %q", gotBodies)
	}
	if strings.Contains(gotBodies, secret) {
		t.Fatal("fake secret reached the upstream body")
	}
	if !strings.Contains(gotQueries, "[REDACTED:redact-key]") {
		t.Fatalf("upstream query did not receive placeholder: %q", gotQueries)
	}
	if strings.Contains(gotQueries, secret) {
		t.Fatal("fake secret reached the upstream query")
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, secret) {
		t.Fatalf("fake secret leaked into audit log: %s", text)
	}
	if !strings.Contains(text, `"redacted":["redact-key"]`) {
		t.Fatalf("audit log missing redacted pattern name: %s", text)
	}
	if strings.Count(text, "\n") != 2 {
		t.Fatalf("audit log has %d lines, want 2: %s", strings.Count(text, "\n"), text)
	}
}

func readAuditRecords(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var records []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid audit JSON line %q: %v", line, err)
		}
		records = append(records, rec)
	}
	return records
}

func TestRunEndToEndConnectAuditAndCleanup(t *testing.T) {
	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tls-upstream-ok")
	}))
	defer tlsUpstream.Close()
	u, err := url.Parse(tlsUpstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	policyPath := writePolicyFile(t, dir, fmt.Sprintf(e2eConnectPolicy, port))
	logPath := filepath.Join(dir, "connect.jsonl")
	t.Setenv("EG_TEST_HELPER", "connect")
	t.Setenv("EG_TEST_TLS_URL", tlsUpstream.URL)
	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}

	records := readAuditRecords(t, logPath)
	if len(records) != 2 {
		t.Fatalf("got %d audit records, want 2: %v", len(records), records)
	}
	var allowed, denied bool
	for _, rec := range records {
		if rec["kind"] != "connect" || rec["uninspected"] != true {
			t.Fatalf("unexpected connect audit record: %v", rec)
		}
		switch rec["host"] {
		case "127.0.0.1":
			allowed = true
			if rec["decision"] != "allow" || rec["rule"] != "local-tls" ||
				rec["status"] != float64(200) || rec["port"] != float64(port) {
				t.Fatalf("unexpected allowed connect record: %v", rec)
			}
		case "blocked.invalid":
			denied = true
			if rec["decision"] != "deny" || rec["rule"] != "default" ||
				rec["status"] != float64(403) || rec["port"] != float64(443) {
				t.Fatalf("unexpected denied connect record: %v", rec)
			}
		default:
			t.Fatalf("unexpected host in audit record: %v", rec)
		}
	}
	if !allowed || !denied {
		t.Fatalf("missing connect audit records: allowed=%v denied=%v records=%v", allowed, denied, records)
	}

	stderrText := errb.String()
	idx := strings.Index(stderrText, "proxy on ")
	if idx < 0 {
		t.Fatalf("proxy address missing from stderr: %q", stderrText)
	}
	addr := stderrText[idx+len("proxy on "):]
	if end := strings.IndexAny(addr, " \t\r\n"); end >= 0 {
		addr = addr[:end]
	}
	if conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
		conn.Close()
		t.Fatalf("proxy still listening at %s after run", addr)
	}
}

func TestRunEndToEndStreamingPlainHTTP(t *testing.T) {
	var releaseOnce sync.Once
	release := make(chan struct{})
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first\n")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-release
		_, _ = io.WriteString(w, "last\n")
	}))
	defer upstream.Close()

	dir := t.TempDir()
	policyPath := writeE2EPolicy(t, dir)
	logPath := filepath.Join(dir, "stream.jsonl")
	marker := filepath.Join(dir, "first-chunk")
	t.Setenv("EG_TEST_HELPER", "stream")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	t.Setenv("EG_TEST_STREAM_MARKER", marker)

	var out, errb bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	}()

	deadline := time.Now().Add(5 * time.Second)
	markerSeen := false
	for time.Now().Before(deadline) {
		if _, err := os.Stat(marker); err == nil {
			markerSeen = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	unblock()

	var code int
	select {
	case code = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("run did not finish after releasing the stream")
	}
	if !markerSeen {
		t.Fatalf("child did not receive the first chunk while the stream was open; exit=%d stderr=%s", code, errb.String())
	}
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 || records[0]["decision"] != "allow" || records[0]["path"] != "/stream" {
		t.Fatalf("unexpected streaming audit records: %v", records)
	}
}

func TestRunEndToEndHeaderSecretBlocked(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-fake-" + hex.EncodeToString(raw)

	dir := t.TempDir()
	policyPath := writeE2EPolicy(t, dir)
	logPath := filepath.Join(dir, "header-secret.jsonl")
	t.Setenv("EG_TEST_HELPER", "header-secret")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	t.Setenv("EG_TEST_SECRET", secret)

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream received %d requests, want 0", hits.Load())
	}
	if strings.Contains(errb.String(), secret) {
		t.Fatalf("fake secret leaked to stderr: %s", errb.String())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(data)
	if strings.Contains(logText, secret) {
		t.Fatalf("fake secret leaked into audit log: %s", logText)
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("got %d audit records, want 1: %v", len(records), records)
	}
	rec := records[0]
	if rec["decision"] != "secret" || rec["rule"] != "pattern:fake-key" ||
		rec["host"] != "127.0.0.1" || rec["path"] != "/v1/header-check" ||
		rec["status"] != float64(403) {
		t.Fatalf("unexpected header-secret audit record: %v", rec)
	}
}

func TestRunEndToEndEncodedRedactFailClosed(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-redact-" + hex.EncodeToString(raw)

	dir := t.TempDir()
	policyPath := writeRedactPolicy(t, dir)
	logPath := filepath.Join(dir, "encoded-redact.jsonl")
	t.Setenv("EG_TEST_HELPER", "encoded-redact-secret")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	t.Setenv("EG_TEST_SECRET", secret)

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream received %d requests, want 0", hits.Load())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(data)
	if strings.Contains(logText, secret) {
		t.Fatalf("fake secret leaked into audit log: %s", logText)
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("got %d audit records, want 1: %v", len(records), records)
	}
	rec := records[0]
	reason, _ := rec["reason"].(string)
	if rec["decision"] != "secret" || rec["rule"] != "pattern:redact-key" ||
		rec["host"] != "127.0.0.1" || rec["path"] != "/v1/encoded" ||
		rec["status"] != float64(403) || !strings.Contains(reason, "redact-key") {
		t.Fatalf("unexpected encoded-redact audit record: %v", rec)
	}
}

func TestRunEndToEndPathRedacted(t *testing.T) {
	pathCh := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathCh <- r.URL.Path
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-redact-" + hex.EncodeToString(raw)

	dir := t.TempDir()
	policyPath := writeRedactPolicy(t, dir)
	logPath := filepath.Join(dir, "path-redact.jsonl")
	t.Setenv("EG_TEST_HELPER", "redact-path")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	t.Setenv("EG_TEST_SECRET", secret)

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	select {
	case got := <-pathCh:
		if got != "/v1/[REDACTED:redact-key]" {
			t.Fatalf("upstream path = %q, want placeholder", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive the path request")
	}
	if strings.Contains(errb.String(), secret) {
		t.Fatalf("fake secret leaked to stderr: %s", errb.String())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(data)
	if strings.Contains(logText, secret) {
		t.Fatalf("fake secret leaked into audit log: %s", logText)
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("got %d audit records, want 1: %v", len(records), records)
	}
	rec := records[0]
	if rec["decision"] != "allow" || rec["rule"] != "local-upstream" ||
		rec["host"] != "127.0.0.1" || rec["path"] != "/v1/[REDACTED:redact-key]" ||
		rec["status"] != float64(200) {
		t.Fatalf("unexpected path-redact audit record: %v", rec)
	}
	redacted, ok := rec["redacted"].([]any)
	if !ok || len(redacted) != 1 || redacted[0] != "redact-key" {
		t.Fatalf("audit record missing redacted pattern name: %v", rec)
	}
}

func TestRunEndToEndHeaderRedacted(t *testing.T) {
	headerCh := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headerCh <- r.Header.Get("X-Api-Key")
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-redact-" + hex.EncodeToString(raw)

	dir := t.TempDir()
	policyPath := writeRedactPolicy(t, dir)
	logPath := filepath.Join(dir, "header-redact.jsonl")
	t.Setenv("EG_TEST_HELPER", "redact-header")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	t.Setenv("EG_TEST_SECRET", secret)

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	select {
	case got := <-headerCh:
		if got != "[REDACTED:redact-key]" {
			t.Fatalf("upstream header = %q, want placeholder", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive the header request")
	}
	if strings.Contains(errb.String(), secret) {
		t.Fatalf("fake secret leaked to stderr: %s", errb.String())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(data)
	if strings.Contains(logText, secret) {
		t.Fatalf("fake secret leaked into audit log: %s", logText)
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("got %d audit records, want 1: %v", len(records), records)
	}
	rec := records[0]
	if rec["decision"] != "allow" || rec["rule"] != "local-upstream" ||
		rec["host"] != "127.0.0.1" || rec["path"] != "/v1/header-redact" ||
		rec["status"] != float64(200) {
		t.Fatalf("unexpected header-redact audit record: %v", rec)
	}
	redacted, ok := rec["redacted"].([]any)
	if !ok || len(redacted) != 1 || redacted[0] != "redact-key" {
		t.Fatalf("audit record missing redacted pattern name: %v", rec)
	}
}

func isolateUserCache(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	switch runtime.GOOS {
	case "windows":
		t.Setenv("LOCALAPPDATA", base)
	case "darwin":
		t.Setenv("HOME", base)
	default:
		t.Setenv("XDG_CACHE_HOME", base)
	}
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(cacheDir, "agent-egress-guard", "sessions")
}

func TestRunEndToEndProxyAuthRequiredNotLogged(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	dir := t.TempDir()
	policyPath := writeE2EPolicy(t, dir)
	logPath := filepath.Join(dir, "no-auth.jsonl")
	t.Setenv("EG_TEST_HELPER", "no-auth")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream received %d requests, want 0", hits.Load())
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 0 {
		t.Fatalf("unauthenticated proxy request was logged: %v", records)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 0 {
		t.Fatalf("audit log is not empty: %q", data)
	}
}

func urlPort(t *testing.T, rawURL string) int {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestRunEndToEndRedactionDisabledAndBodyScanScoped(t *testing.T) {
	type capture struct {
		query  string
		header string
		body   string
	}

	t.Run("redaction disabled forwards matching content", func(t *testing.T) {
		var hits atomic.Int64
		capCh := make(chan capture, 1)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			b, _ := io.ReadAll(r.Body)
			capCh <- capture{query: r.URL.Query().Get("q"), header: r.Header.Get("X-Api-Key"), body: string(b)}
			_, _ = io.WriteString(w, "upstream-ok")
		}))
		defer upstream.Close()

		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		secret := "sk-fake-" + hex.EncodeToString(raw)

		dir := t.TempDir()
		policyPath := writePolicyFile(t, dir, e2eRedactionDisabledPolicy)
		logPath := filepath.Join(dir, "redaction-disabled.jsonl")
		t.Setenv("EG_TEST_HELPER", "redaction-disabled")
		t.Setenv("EG_TEST_TARGET", upstream.URL)
		t.Setenv("EG_TEST_SECRET", secret)

		var out, errb bytes.Buffer
		code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
		if code != 0 {
			t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
		}
		if hits.Load() != 1 {
			t.Fatalf("upstream received %d requests, want 1", hits.Load())
		}
		got := <-capCh
		if !strings.Contains(got.query, secret) || !strings.Contains(got.header, secret) || !strings.Contains(got.body, secret) {
			t.Fatalf("disabled redaction changed content: %+v", got)
		}
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), secret) {
			t.Fatalf("secret leaked into audit log: %s", data)
		}
		records := readAuditRecords(t, logPath)
		if len(records) != 1 || records[0]["decision"] != "allow" || records[0]["status"] != float64(200) {
			t.Fatalf("unexpected audit records: %v", records)
		}
	})

	t.Run("body scan off skips body but blocks headers", func(t *testing.T) {
		var hits atomic.Int64
		bodyCh := make(chan string, 1)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			b, _ := io.ReadAll(r.Body)
			bodyCh <- string(b)
			_, _ = io.WriteString(w, "upstream-ok")
		}))
		defer upstream.Close()

		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		secret := "sk-fake-" + hex.EncodeToString(raw)

		dir := t.TempDir()
		policyPath := writePolicyFile(t, dir, e2eBodyScanOffPolicy)
		logPath := filepath.Join(dir, "body-scan-off.jsonl")
		t.Setenv("EG_TEST_HELPER", "body-scan-off")
		t.Setenv("EG_TEST_TARGET", upstream.URL)
		t.Setenv("EG_TEST_SECRET", secret)

		var out, errb bytes.Buffer
		code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
		if code != 0 {
			t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
		}
		if hits.Load() != 1 {
			t.Fatalf("upstream received %d requests, want 1", hits.Load())
		}
		if got := <-bodyCh; !strings.Contains(got, secret) {
			t.Fatalf("body-scan-off body did not reach upstream: %q", got)
		}
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), secret) {
			t.Fatalf("secret leaked into audit log: %s", data)
		}
		records := readAuditRecords(t, logPath)
		if len(records) != 2 {
			t.Fatalf("got %d audit records, want 2: %v", len(records), records)
		}
		var allowed, blocked bool
		for _, rec := range records {
			switch rec["decision"] {
			case "allow":
				allowed = true
				if rec["path"] != "/v1/body-only" || rec["status"] != float64(200) {
					t.Fatalf("unexpected allow record: %v", rec)
				}
			case "secret":
				blocked = true
				if rec["rule"] != "pattern:fake-key" || rec["path"] != "/v1/header-block" || rec["status"] != float64(403) {
					t.Fatalf("unexpected secret record: %v", rec)
				}
			default:
				t.Fatalf("unexpected audit record: %v", rec)
			}
		}
		if !allowed || !blocked {
			t.Fatalf("missing expected audit records: %v", records)
		}
	})
}

func TestRunEndToEndUpstreamDialFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	var otherHits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		_, _ = io.WriteString(w, "other")
	}))
	defer other.Close()

	dir := t.TempDir()
	policyPath := writePolicyFile(t, dir, fmt.Sprintf(e2eDestinationPolicy, closedPort, "http"))
	logPath := filepath.Join(dir, "dial-failure.jsonl")
	t.Setenv("EG_TEST_HELPER", "expect-502")
	t.Setenv("EG_TEST_TARGET", fmt.Sprintf("http://127.0.0.1:%d/dial-failure", closedPort))

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if otherHits.Load() != 0 {
		t.Fatalf("unrelated host received %d requests, want 0", otherHits.Load())
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("got %d audit records, want 1: %v", len(records), records)
	}
	rec := records[0]
	reason, _ := rec["reason"].(string)
	if rec["decision"] != "error" || rec["rule"] != "local-upstream" ||
		rec["host"] != "127.0.0.1" || rec["port"] != float64(closedPort) ||
		rec["path"] != "/dial-failure" || rec["status"] != float64(502) ||
		!strings.Contains(reason, "upstream request failed") {
		t.Fatalf("unexpected dial-failure audit record: %v", rec)
	}

	stderrText := errb.String()
	idx := strings.Index(stderrText, "proxy on ")
	if idx < 0 {
		t.Fatalf("proxy address missing from stderr: %q", stderrText)
	}
	addr := stderrText[idx+len("proxy on "):]
	if end := strings.IndexAny(addr, " \t\r\n"); end >= 0 {
		addr = addr[:end]
	}
	if conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
		conn.Close()
		t.Fatalf("proxy still listening at %s after run", addr)
	}
}

func TestRunEndToEndDestinationMismatch(t *testing.T) {
	t.Run("wrong port", func(t *testing.T) {
		var allowedHits, wrongHits atomic.Int64
		allowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			allowedHits.Add(1)
			_, _ = io.WriteString(w, "allowed")
		}))
		defer allowed.Close()
		wrong := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			wrongHits.Add(1)
			_, _ = io.WriteString(w, "wrong")
		}))
		defer wrong.Close()

		dir := t.TempDir()
		policyPath := writePolicyFile(t, dir, fmt.Sprintf(e2eDestinationPolicy, urlPort(t, allowed.URL), "http"))
		logPath := filepath.Join(dir, "wrong-port.jsonl")
		t.Setenv("EG_TEST_HELPER", "expect-403")
		t.Setenv("EG_TEST_TARGET", wrong.URL+"/wrong-port")
		var out, errb bytes.Buffer
		code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
		if code != 0 {
			t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
		}
		if allowedHits.Load() != 0 || wrongHits.Load() != 0 {
			t.Fatalf("upstream contacted: allowed=%d wrong=%d", allowedHits.Load(), wrongHits.Load())
		}
		records := readAuditRecords(t, logPath)
		if len(records) != 1 {
			t.Fatalf("got %d audit records, want 1: %v", len(records), records)
		}
		rec := records[0]
		if rec["decision"] != "deny" || rec["rule"] != "default" ||
			rec["host"] != "127.0.0.1" || rec["path"] != "/wrong-port" ||
			rec["status"] != float64(403) {
			t.Fatalf("unexpected wrong-port audit record: %v", rec)
		}
	})

	t.Run("wrong scheme", func(t *testing.T) {
		var hits atomic.Int64
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = io.WriteString(w, "upstream")
		}))
		defer upstream.Close()

		dir := t.TempDir()
		policyPath := writePolicyFile(t, dir, fmt.Sprintf(e2eDestinationPolicy, urlPort(t, upstream.URL), "https"))
		logPath := filepath.Join(dir, "wrong-scheme.jsonl")
		t.Setenv("EG_TEST_HELPER", "expect-403")
		t.Setenv("EG_TEST_TARGET", upstream.URL+"/wrong-scheme")
		var out, errb bytes.Buffer
		code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
		if code != 0 {
			t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
		}
		if hits.Load() != 0 {
			t.Fatalf("upstream received %d requests, want 0", hits.Load())
		}
		records := readAuditRecords(t, logPath)
		if len(records) != 1 {
			t.Fatalf("got %d audit records, want 1: %v", len(records), records)
		}
		rec := records[0]
		if rec["decision"] != "deny" || rec["rule"] != "default" ||
			rec["host"] != "127.0.0.1" || rec["path"] != "/wrong-scheme" ||
			rec["status"] != float64(403) {
			t.Fatalf("unexpected wrong-scheme audit record: %v", rec)
		}
	})
}

func TestRunEndToEndOversizedBodyBlocked(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	dir := t.TempDir()
	policyPath := writeE2EPolicy(t, dir)
	logPath := filepath.Join(dir, "oversize.jsonl")
	t.Setenv("EG_TEST_HELPER", "oversize-body")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream received %d requests, want 0", hits.Load())
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("got %d audit records, want 1: %v", len(records), records)
	}
	rec := records[0]
	if rec["decision"] != "secret" || rec["rule"] != "body_scan" ||
		rec["host"] != "127.0.0.1" || rec["path"] != "/v1/large" ||
		rec["status"] != float64(403) {
		t.Fatalf("unexpected oversized-body audit record: %v", rec)
	}
}

func TestRunEndToEndConnectHostSecretRejected(t *testing.T) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-fake-" + hex.EncodeToString(raw)

	dir := t.TempDir()
	policyPath := writePolicyFile(t, dir, e2eConnectSecretHostPolicy)
	logPath := filepath.Join(dir, "connect-secret-host.jsonl")
	t.Setenv("EG_TEST_HELPER", "connect-secret-host")
	t.Setenv("EG_TEST_SECRET", secret)

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if strings.Contains(strings.ToLower(errb.String()), strings.ToLower(secret)) {
		t.Fatalf("fake secret leaked to stderr: %s", errb.String())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(data)
	if strings.Contains(strings.ToLower(logText), strings.ToLower(secret)) {
		t.Fatalf("fake secret leaked into audit log: %s", logText)
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("got %d audit records, want 1: %v", len(records), records)
	}
	rec := records[0]
	reason, _ := rec["reason"].(string)
	if rec["kind"] != "connect" || rec["method"] != "CONNECT" ||
		rec["decision"] != "secret" || rec["rule"] != "pattern:fake-key" ||
		rec["host"] != "[REDACTED:fake-key].wild.test" || rec["port"] != float64(443) ||
		rec["status"] != float64(403) || rec["uninspected"] != true ||
		!strings.Contains(reason, "host name matched secret pattern fake-key") {
		t.Fatalf("unexpected connect secret-host audit record: %v", rec)
	}
}

func TestRunEndToEndLoopFalsePositiveControl(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	dir := t.TempDir()
	policyPath := writePolicyFile(t, dir, fmt.Sprintf(e2eLimitPolicy, 50, 100, 3))
	logPath := filepath.Join(dir, "loop-fp.jsonl")
	t.Setenv("EG_TEST_HELPER", "loop-false-positive")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if hits.Load() != 4 {
		t.Fatalf("upstream received %d requests, want 4", hits.Load())
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 5 {
		t.Fatalf("got %d audit records, want 5: %v", len(records), records)
	}
	allowed, limited := 0, 0
	allowedPaths := map[string]int{}
	for _, rec := range records {
		switch rec["decision"] {
		case "allow":
			allowed++
			if rec["status"] != float64(200) || rec["host"] != "127.0.0.1" {
				t.Fatalf("unexpected allow record: %v", rec)
			}
			path, _ := rec["path"].(string)
			allowedPaths[path]++
		case "limit":
			limited++
			if rec["rule"] != "loop_repeat_threshold" || rec["status"] != float64(429) || rec["path"] != "/v1/charge" {
				t.Fatalf("unexpected limit record: %v", rec)
			}
		default:
			t.Fatalf("unexpected audit record: %v", rec)
		}
	}
	if allowed != 4 || limited != 1 {
		t.Fatalf("decisions allow=%d limit=%d, want 4 and 1: %v", allowed, limited, records)
	}
	if allowedPaths["/v1/charge"] != 3 || allowedPaths["/v1/other"] != 1 {
		t.Fatalf("unexpected allowed path counts: %v", allowedPaths)
	}
}

func TestRunEndToEndNonzeroExitCleanup(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	dir := t.TempDir()
	policyPath := writeE2EPolicy(t, dir)
	logPath := filepath.Join(dir, "nonzero.jsonl")
	t.Setenv("EG_TEST_HELPER", "request-exit7")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 7 {
		t.Fatalf("run exit = %d, want 7; stderr = %s", code, errb.String())
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream received %d requests, want 1", hits.Load())
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 || records[0]["decision"] != "allow" ||
		records[0]["path"] != "/before-exit" || records[0]["status"] != float64(200) {
		t.Fatalf("unexpected audit records after nonzero exit: %v", records)
	}
	stderrText := errb.String()
	idx := strings.Index(stderrText, "proxy on ")
	if idx < 0 {
		t.Fatalf("proxy address missing from stderr: %q", stderrText)
	}
	addr := stderrText[idx+len("proxy on "):]
	if end := strings.IndexAny(addr, " \t\r\n"); end >= 0 {
		addr = addr[:end]
	}
	if conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
		conn.Close()
		t.Fatalf("proxy still listening at %s after nonzero child exit", addr)
	}
}

func TestRunEndToEndAuditBodyModeFullMetadataOnly(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "response-body-value")
	}))
	defer upstream.Close()

	dir := t.TempDir()
	policyPath := writePolicyFile(t, dir, e2eBodyModeFullPolicy)
	logPath := filepath.Join(dir, "body-mode-full.jsonl")
	t.Setenv("EG_TEST_HELPER", "body-mode-full")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream received %d requests, want 1", hits.Load())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(data)
	for _, forbidden := range []string{
		"query-only-value", "header-only-value", "request-body-value", "response-body-value",
	} {
		if strings.Contains(logText, forbidden) {
			t.Fatalf("audit log leaked %q despite metadata-only guarantee: %s", forbidden, logText)
		}
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("got %d audit records, want 1: %v", len(records), records)
	}
	rec := records[0]
	if rec["decision"] != "allow" || rec["host"] != "127.0.0.1" ||
		rec["path"] != "/v1/meta" || rec["status"] != float64(200) {
		t.Fatalf("unexpected body-mode-full audit record: %v", rec)
	}
	for _, key := range []string{"body", "headers", "header", "query", "request_body", "response_body"} {
		if _, ok := rec[key]; ok {
			t.Fatalf("audit record contains forbidden field %q: %v", key, rec)
		}
	}
}

func TestRunEndToEndDefaultAskDenied(t *testing.T) {
	dir := t.TempDir()
	policyPath := writePolicyFile(t, dir, e2eAskPolicy)
	logPath := filepath.Join(dir, "ask.jsonl")
	t.Setenv("EG_TEST_HELPER", "ask-check")
	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("got %d audit records, want 1: %v", len(records), records)
	}
	rec := records[0]
	reason, _ := rec["reason"].(string)
	if rec["decision"] != "deny" || rec["rule"] != "default" ||
		rec["host"] != "blocked.invalid" || rec["path"] != "/ask-path" ||
		rec["status"] != float64(403) || !strings.Contains(reason, "ask is denied") {
		t.Fatalf("unexpected ask audit record: %v", rec)
	}
}

func TestRunEndToEndInvalidHostRejected(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()
	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	invalidTarget := "http://127.1:" + u.Port() + "/invalid-host-path"

	dir := t.TempDir()
	policyPath := writeE2EPolicy(t, dir)
	logPath := filepath.Join(dir, "invalid-host.jsonl")
	t.Setenv("EG_TEST_HELPER", "invalid-host")
	t.Setenv("EG_TEST_TARGET", invalidTarget)
	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream received %d requests, want 0", hits.Load())
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("got %d audit records, want 1: %v", len(records), records)
	}
	rec := records[0]
	reason, _ := rec["reason"].(string)
	if rec["decision"] != "deny" || rec["rule"] != "invalid-host" ||
		rec["status"] != float64(403) || !strings.Contains(reason, "numeric top-level label") {
		t.Fatalf("unexpected invalid-host audit record: %v", rec)
	}
}

func TestRunEndToEndDefaultLogRetention(t *testing.T) {
	t.Run("prunes old default logs", func(t *testing.T) {
		sessionsDir := isolateUserCache(t)
		if err := os.MkdirAll(sessionsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		oldLog := filepath.Join(sessionsDir, "old.jsonl")
		recentLog := filepath.Join(sessionsDir, "recent.jsonl")
		notes := filepath.Join(sessionsDir, "notes.txt")
		for _, path := range []string{oldLog, recentLog, notes} {
			if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		past := time.Now().Add(-48 * time.Hour)
		if err := os.Chtimes(oldLog, past, past); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(notes, past, past); err != nil {
			t.Fatal(err)
		}

		dir := t.TempDir()
		policyPath := writeE2EPolicy(t, dir)
		t.Setenv("EG_TEST_HELPER", "7")
		var out, errb bytes.Buffer
		code := run([]string{"run", "--policy", policyPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
		if code != 7 {
			t.Fatalf("run exit = %d, want 7; stderr = %s", code, errb.String())
		}
		if _, err := os.Stat(oldLog); !os.IsNotExist(err) {
			t.Fatalf("old session log was not pruned: stat err %v", err)
		}
		for _, keep := range []string{recentLog, notes} {
			if _, err := os.Stat(keep); err != nil {
				t.Fatalf("file %s should have been kept: %v", keep, err)
			}
		}
		entries, err := os.ReadDir(sessionsDir)
		if err != nil {
			t.Fatal(err)
		}
		var jsonl []string
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".jsonl") {
				jsonl = append(jsonl, entry.Name())
			}
		}
		if len(jsonl) != 2 {
			t.Fatalf("got %d jsonl logs (%v), want recent + new session", len(jsonl), jsonl)
		}
		newLog := false
		for _, name := range jsonl {
			if name != filepath.Base(recentLog) {
				newLog = true
			}
		}
		if !newLog {
			t.Fatalf("new default session log was not created: %v", jsonl)
		}
	})

	t.Run("audit disabled creates no default log", func(t *testing.T) {
		sessionsDir := isolateUserCache(t)
		dir := t.TempDir()
		policyPath := writePolicyFile(t, dir, e2eNoAuditPolicy)
		t.Setenv("EG_TEST_HELPER", "7")
		var out, errb bytes.Buffer
		code := run([]string{"run", "--policy", policyPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
		if code != 7 {
			t.Fatalf("run exit = %d, want 7; stderr = %s", code, errb.String())
		}
		if _, err := os.Stat(sessionsDir); !os.IsNotExist(err) {
			t.Fatalf("audit disabled created default session directory: stat err %v", err)
		}
	})
}

func TestRunEndToEndAuditDisabledAndChildEnv(t *testing.T) {
	dir := t.TempDir()
	policyPath := writePolicyFile(t, dir, e2eNoAuditPolicy)
	logPath := filepath.Join(dir, "should-not-exist.jsonl")
	t.Setenv("EG_TEST_HELPER", "env-check")
	t.Setenv("HTTP_PROXY", "http://stale.invalid:1")
	t.Setenv("HTTPS_PROXY", "http://stale.invalid:2")
	t.Setenv("ALL_PROXY", "http://stale.invalid:3")
	t.Setenv("http_proxy", "http://stale.invalid:4")
	t.Setenv("https_proxy", "http://stale.invalid:5")
	t.Setenv("all_proxy", "http://stale.invalid:6")
	t.Setenv("HtTp_PrOxY", "http://stale.invalid:7")
	t.Setenv("HttPs_PrOxY", "http://stale.invalid:8")
	t.Setenv("All_Proxy", "http://stale.invalid:9")
	t.Setenv("NO_PROXY", "stale.invalid")
	t.Setenv("no_proxy", "stale.invalid")
	t.Setenv("No_Proxy", "stale.invalid")

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("log file was created with audit disabled: stat err %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "policy.json" {
		t.Fatalf("unexpected files in session dir: %v", entries)
	}

	vals := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("unexpected child env output %q", line)
		}
		vals[key] = value
	}
	proxyURL := vals["HTTP_PROXY"]
	if proxyURL == "" {
		t.Fatal("child did not receive HTTP_PROXY")
	}
	u, err := url.Parse(proxyURL)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User == nil || u.User.Username() != "egressguard" {
		t.Fatalf("unexpected proxy URL %q: %v", proxyURL, err)
	}
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if vals[key] != proxyURL {
			t.Fatalf("%s = %q, want %q", key, vals[key], proxyURL)
		}
	}
	for _, key := range []string{"HtTp_PrOxY", "HttPs_PrOxY", "All_Proxy"} {
		if value := vals[key]; value != "" && value != proxyURL {
			t.Fatalf("%s = %q, want removed or replaced proxy", key, value)
		}
	}
	for _, key := range []string{"NO_PROXY", "no_proxy", "No_Proxy"} {
		if vals[key] != "" {
			t.Fatalf("%s = %q, want empty", key, vals[key])
		}
	}
	if vals["EGRESSGUARD_SESSION"] == "" {
		t.Fatal("child did not receive EGRESSGUARD_SESSION")
	}
	if strings.Contains(out.String(), "stale.invalid") {
		t.Fatalf("inherited proxy value survived: %s", out.String())
	}
}

func TestRunEndToEndHeaderNameRedactFailClosed(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-redact-" + hex.EncodeToString(raw)

	dir := t.TempDir()
	policyPath := writePolicyFile(t, dir, e2eHeaderNameRedactPolicy)
	logPath := filepath.Join(dir, "header-name-redact.jsonl")
	t.Setenv("EG_TEST_HELPER", "header-name-redact")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	t.Setenv("EG_TEST_SECRET", secret)

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream received %d requests, want 0", hits.Load())
	}
	if strings.Contains(strings.ToLower(errb.String()), strings.ToLower(secret)) {
		t.Fatalf("fake secret leaked to stderr: %s", errb.String())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(data)
	if strings.Contains(strings.ToLower(logText), strings.ToLower(secret)) {
		t.Fatalf("fake secret leaked into audit log: %s", logText)
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("got %d audit records, want 1: %v", len(records), records)
	}
	rec := records[0]
	reason, _ := rec["reason"].(string)
	if rec["decision"] != "secret" || rec["rule"] != "pattern:redact-key" ||
		rec["host"] != "127.0.0.1" || rec["path"] != "/v1/header-name-redact" ||
		rec["status"] != float64(403) || !strings.Contains(reason, "redact-key") {
		t.Fatalf("unexpected header-name-redact audit record: %v", rec)
	}
}

func TestRunEndToEndHeaderNameSecretBlocked(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-fake-" + hex.EncodeToString(raw)

	dir := t.TempDir()
	policyPath := writePolicyFile(t, dir, e2eHeaderNamePolicy)
	logPath := filepath.Join(dir, "header-name-secret.jsonl")
	t.Setenv("EG_TEST_HELPER", "header-name-secret")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	t.Setenv("EG_TEST_SECRET", secret)

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream received %d requests, want 0", hits.Load())
	}
	if strings.Contains(strings.ToLower(errb.String()), strings.ToLower(secret)) {
		t.Fatalf("fake secret leaked to stderr: %s", errb.String())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(data)
	if strings.Contains(strings.ToLower(logText), strings.ToLower(secret)) {
		t.Fatalf("fake secret leaked into audit log: %s", logText)
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("got %d audit records, want 1: %v", len(records), records)
	}
	rec := records[0]
	if rec["decision"] != "secret" || rec["rule"] != "pattern:fake-key" ||
		rec["host"] != "127.0.0.1" || rec["path"] != "/v1/header-name-check" ||
		rec["status"] != float64(403) {
		t.Fatalf("unexpected header-name-secret audit record: %v", rec)
	}
}

func TestRunEndToEndPathSecretBlocked(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-fake-" + hex.EncodeToString(raw)

	dir := t.TempDir()
	policyPath := writeE2EPolicy(t, dir)
	logPath := filepath.Join(dir, "path-secret.jsonl")
	t.Setenv("EG_TEST_HELPER", "path-secret")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	t.Setenv("EG_TEST_SECRET", secret)

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream received %d requests, want 0", hits.Load())
	}
	if strings.Contains(errb.String(), secret) {
		t.Fatalf("fake secret leaked to stderr: %s", errb.String())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(data)
	if strings.Contains(logText, secret) {
		t.Fatalf("fake secret leaked into audit log: %s", logText)
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("got %d audit records, want 1: %v", len(records), records)
	}
	rec := records[0]
	if rec["decision"] != "secret" || rec["rule"] != "pattern:fake-key" ||
		rec["host"] != "127.0.0.1" || rec["path"] != "/v1/[REDACTED:fake-key]" ||
		rec["status"] != float64(403) {
		t.Fatalf("unexpected path-secret audit record: %v", rec)
	}
}

func TestRunEndToEndQuerySecretBlocked(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-fake-" + hex.EncodeToString(raw)

	dir := t.TempDir()
	policyPath := writeE2EPolicy(t, dir)
	logPath := filepath.Join(dir, "query-secret.jsonl")
	t.Setenv("EG_TEST_HELPER", "query-secret")
	t.Setenv("EG_TEST_TARGET", upstream.URL)
	t.Setenv("EG_TEST_SECRET", secret)

	var out, errb bytes.Buffer
	code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream received %d requests, want 0", hits.Load())
	}
	if strings.Contains(errb.String(), secret) {
		t.Fatalf("fake secret leaked to stderr: %s", errb.String())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(data)
	if strings.Contains(logText, secret) {
		t.Fatalf("fake secret leaked into audit log: %s", logText)
	}
	records := readAuditRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("got %d audit records, want 1: %v", len(records), records)
	}
	rec := records[0]
	if rec["decision"] != "secret" || rec["rule"] != "pattern:fake-key" ||
		rec["host"] != "127.0.0.1" || rec["path"] != "/v1/search" ||
		rec["status"] != float64(403) {
		t.Fatalf("unexpected query-secret audit record: %v", rec)
	}
}

func TestRunEndToEndLimits(t *testing.T) {
	tests := []struct {
		name       string
		mode       string
		perMinute  int
		total      int
		loopThresh int
		allowed    int
		limitRule  string
	}{
		{"loop threshold", "loop", 50, 100, 3, 2, "loop_repeat_threshold"},
		{"per-minute cap", "perminute", 3, 100, 10, 3, "max_requests_per_minute"},
		{"total cap", "total", 50, 2, 10, 2, "max_total_requests"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int64
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				_, _ = io.WriteString(w, "ok")
			}))
			defer upstream.Close()

			dir := t.TempDir()
			policyPath := writePolicyFile(t, dir, fmt.Sprintf(e2eLimitPolicy, tc.perMinute, tc.total, tc.loopThresh))
			logPath := filepath.Join(dir, "limit.jsonl")
			t.Setenv("EG_TEST_HELPER", "limit")
			t.Setenv("EG_TEST_TARGET", upstream.URL)
			t.Setenv("EG_TEST_LIMIT_MODE", tc.mode)

			var out, errb bytes.Buffer
			code := run([]string{"run", "--policy", policyPath, "--log", logPath, "--", os.Args[0], "-test.run=TestHelperProcess"}, nil, &out, &errb)
			if code != 0 {
				t.Fatalf("run exit = %d, stderr = %s", code, errb.String())
			}
			if hits.Load() != int64(tc.allowed) {
				t.Fatalf("upstream received %d requests, want %d", hits.Load(), tc.allowed)
			}
			records := readAuditRecords(t, logPath)
			if len(records) != 5 {
				t.Fatalf("got %d audit records, want 5: %v", len(records), records)
			}
			allowed, limited := 0, 0
			for _, rec := range records {
				switch rec["decision"] {
				case "allow":
					allowed++
					if rec["status"] != float64(200) {
						t.Fatalf("unexpected allow record: %v", rec)
					}
				case "limit":
					limited++
					if rec["status"] != float64(429) || rec["rule"] != tc.limitRule {
						t.Fatalf("unexpected limit record: %v", rec)
					}
				default:
					t.Fatalf("unexpected audit decision: %v", rec)
				}
			}
			if allowed != tc.allowed || limited != 5-tc.allowed {
				t.Fatalf("decisions allow=%d limit=%d, want allow=%d limit=%d (records %v)", allowed, limited, tc.allowed, 5-tc.allowed, records)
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

func TestDoctorListsUnenforcedPolicyFields(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"doctor"}, nil, &out, &out); code != 0 {
		t.Fatal(code)
	}
	text := out.String()
	for _, field := range []string{
		"max_concurrent_requests", "max_retries_per_request", "max_spend_usd",
		"redaction.headers", "audit.body_mode", "credential injection", "approval",
	} {
		if !strings.Contains(text, field) {
			t.Fatalf("doctor output missing unenforced field %q:\n%s", field, text)
		}
	}
}
