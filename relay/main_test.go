package main

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestParseTargetURL(t *testing.T) {
	t.Parallel()

	valid := []string{
		"https://nomads.com/mcp",
		"https://example.com:8443/v1/mcp?foo=bar",
	}
	for _, raw := range valid {
		u, err := parseTargetURL(raw)
		if err != nil {
			t.Errorf("parseTargetURL(%q) unexpected error: %v", raw, err)
		}
		if u.String() != raw {
			t.Errorf("parseTargetURL(%q) = %q", raw, u.String())
		}
	}

	invalid := []string{
		"",
		"http://nomads.com/mcp",
		"file:///etc/passwd",
		"https:///no-host",
		"https://user:pass@nomads.com/mcp",
		"://bad",
	}
	for _, raw := range invalid {
		_, err := parseTargetURL(raw)
		if err == nil {
			t.Errorf("parseTargetURL(%q) expected error, got nil", raw)
		}
	}
}

func TestIsPublicAddr(t *testing.T) {
	t.Parallel()

	cases := []struct {
		ip   string
		want bool
	}{
		{"1.1.1.1", true},
		{"8.8.8.8", true},
		{"2606:4700:4700::1111", true},
		{"127.0.0.1", false},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"169.254.169.254", false},
		{"100.64.0.1", false},
		{"0.0.0.0", false},
		{"0.0.0.1", false},
		{"224.0.0.1", false},
		{"::1", false},
		{"fe80::1", false},
		{"fc00::1", false},
		{"64:ff9b::169.254.169.254", false},
		{"::ffff:127.0.0.1", false},
		{"::ffff:169.254.169.254", false},
	}

	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := isPublicAddr(addr); got != tc.want {
			t.Errorf("isPublicAddr(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestProxyForwardsRequestAndStripsRelayHeaders(t *testing.T) {
	t.Parallel()

	var got *http.Request
	var gotBody string
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		got = r.Clone(r.Context())
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, fmt.Errorf("read body: %w", err)
		}
		gotBody = string(body)

		return &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{
				"Content-Type": []string{"application/json"},
			},
			Body: io.NopCloser(strings.NewReader(`{"ok":true}`)),
		}, nil
	})

	handler := newHandler(transport, slog.New(slog.DiscardHandler))
	body := strings.NewReader(`{"method":"tools/list"}`)
	req := httptest.NewRequest(http.MethodPost, "/", body)
	req.Header.Set("X-Target-Url", "https://nomads.com/mcp")
	req.Header.Set("X-Serverless-Authorization", "Bearer google-id-token")
	req.Header.Set("X-Forwarded-For", "203.0.113.1")
	req.Header.Set("Authorization", "Bearer user:secret")
	req.Header.Set("Content-Type", "application/json")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	assertEqual(t, "status", rec.Code, http.StatusOK)
	assertEqual(t, "response body", rec.Body.String(), `{"ok":true}`)
	assertEqual(t, "method", got.Method, http.MethodPost)
	assertEqual(t, "url", got.URL.String(), "https://nomads.com/mcp")
	assertEqual(t, "host", got.Host, "nomads.com")
	assertEqual(
		t,
		"auth",
		got.Header.Get("Authorization"),
		"Bearer user:secret",
	)
	assertEqual(t, "x-target-url", got.Header.Get("X-Target-Url"), "")
	assertEqual(
		t,
		"x-serverless-authorization",
		got.Header.Get("X-Serverless-Authorization"),
		"",
	)
	assertEqual(t, "x-forwarded-for", got.Header.Get("X-Forwarded-For"), "")
	assertEqual(t, "request body", gotBody, `{"method":"tools/list"}`)
}

func assertEqual[T comparable](t *testing.T, name string, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %v, want %v", name, got, want)
	}
}

func TestProxyRejectsLoopbackWithSafeTransport(t *testing.T) {
	t.Parallel()

	handler := newHandler(newSafeTransport(), slog.New(slog.DiscardHandler))

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("X-Target-Url", "https://127.0.0.1:443/mcp")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	assertEqual(t, "status", rec.Code, http.StatusForbidden)
}
