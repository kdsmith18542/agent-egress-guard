package main

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func mockResponse(r *http.Request, code int, reason string) *http.Response {
	h := make(http.Header)
	if reason != "" {
		h.Set("X-Egressguard-Reason", reason)
	}
	return &http.Response{
		StatusCode: code,
		Status:     fmt.Sprintf("%d %s", code, http.StatusText(code)),
		Header:     h,
		Body:       io.NopCloser(strings.NewReader("mock")),
		Request:    r,
	}
}

func TestSecretDemoPassesWithGuard(t *testing.T) {
	api, err := startFakeAPI()
	if err != nil {
		t.Fatal(err)
	}
	defer api.close()
	direct := &http.Transport{Proxy: nil}
	defer direct.CloseIdleConnections()

	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.String(), api.url+"/v1/status") {
			return direct.RoundTrip(r)
		}
		if strings.HasPrefix(r.URL.String(), api.url) {
			return mockResponse(r, http.StatusForbidden, "blocked by policy"), nil
		}
		return mockResponse(r, http.StatusForbidden, "destination denied"), nil
	})}
	if !secretDemo(client, api) {
		t.Fatal("secret demo should pass when the guard blocks the key")
	}
	if api.count() != 1 {
		t.Fatalf("fake API received %d requests, want 1", api.count())
	}
	if api.sawText("sk-fakedemo-") {
		t.Fatal("fake key reached the fake API in the passing scenario")
	}
}

func TestSecretDemoFailsWhenSecretReachesAPI(t *testing.T) {
	api, err := startFakeAPI()
	if err != nil {
		t.Fatal(err)
	}
	defer api.close()
	direct := &http.Transport{Proxy: nil}
	defer direct.CloseIdleConnections()

	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.String(), api.url) {
			return direct.RoundTrip(r)
		}
		return mockResponse(r, http.StatusForbidden, "destination denied"), nil
	})}
	if secretDemo(client, api) {
		t.Fatal("secret demo should fail when the allowed API receives the key")
	}
	if !api.sawText("sk-fakedemo-") {
		t.Fatal("expected the fake key to reach the fake API in the failure scenario")
	}
}

func TestLoopDemoPassesWithRateLimit(t *testing.T) {
	api, err := startFakeAPI()
	if err != nil {
		t.Fatal(err)
	}
	defer api.close()
	direct := &http.Transport{Proxy: nil}
	defer direct.CloseIdleConnections()

	chargeCalls := 0
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/v1/charge") {
			chargeCalls++
			if chargeCalls <= 4 {
				return direct.RoundTrip(r)
			}
			return mockResponse(r, http.StatusTooManyRequests, "the same request was repeated 5 times within 1m0s"), nil
		}
		return direct.RoundTrip(r)
	})}
	if !loopDemo(client, api) {
		t.Fatal("loop demo should pass when the guard limits repeated requests")
	}
	if chargeCalls != 12 {
		t.Fatalf("loop demo sent %d charge requests, want 12", chargeCalls)
	}
	if api.count() != 4 {
		t.Fatalf("fake API received %d requests, want 4", api.count())
	}
}

func TestLoopDemoFailsWithoutRateLimit(t *testing.T) {
	api, err := startFakeAPI()
	if err != nil {
		t.Fatal(err)
	}
	defer api.close()
	direct := &http.Transport{Proxy: nil}
	defer direct.CloseIdleConnections()

	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return direct.RoundTrip(r)
	})}
	if loopDemo(client, api) {
		t.Fatal("loop demo should fail when repeated requests are not limited")
	}
	if api.count() != 12 {
		t.Fatalf("fake API received %d requests, want 12", api.count())
	}
}
