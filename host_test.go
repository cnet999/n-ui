package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestProxyHost(t *testing.T) {
	prev := local
	local = true
	t.Cleanup(func() { local = prev })
	for _, tc := range []struct {
		name, allowed, host string
		status              int
	}{
		{"original host by default", "", "web.example.org:8888", 403},
		{"Lucky target host", "", "127.0.0.1:7891", 200},
		{"loopback without port", "", "127.0.0.1", 200},
		{"IPv6 loopback", "", "[::1]:7891", 200},
		{"public host with permission", "web.example.org:8888", "web.example.org:8888", 200},
		{"SSH fallback", "web.example.org:8888", "localhost:7891", 200},
		{"different port", "web.example.org:8888", "web.example.org:9999", 403},
		{"other domain", "web.example.org:8888", "bad.example.org:8888", 403},
		{"default HTTPS", "web.example.org", "WEB.example.org", 200},
		{"default HTTPS with explicit 443", "web.example.org", "web.example.org:443", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NAVIE_PROXY_HOST", tc.allowed)
			req := httptest.NewRequest("GET", "http://127.0.0.1:7891/", nil)
			req.Host = tc.host
			req.Header.Set("X-Forwarded-Host", "web.example.org:8888")
			w := httptest.NewRecorder()
			routes().ServeHTTP(w, req)
			if w.Code != tc.status || (w.Code == 200 && !strings.Contains(w.Body.String(), "assets/")) {
				t.Fatalf("Host %q returned %d %q", req.Host, w.Code, w.Body.String())
			}
			t.Logf("%s -> HTTP %d %s", tc.host, w.Code, http.StatusText(w.Code))
		})
	}
}

func TestProxyLogin(t *testing.T) {
	fixture(t)
	prev := local
	local = true
	t.Cleanup(func() { local = prev })
	t.Setenv("NAVIE_PROXY_HOST", "web.example.org:8888")
	pw, err := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err = set("admin", string(pw)); err != nil {
		t.Fatal(err)
	}
	h := routes()
	for _, host := range []string{"web.example.org:8888", "127.0.0.1:7891"} {
		r := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Password":"test-password"}`))
		r.Host = host
		r.Header.Set("X-Navie", "1")
		if host == "127.0.0.1:7891" {
			r.Header.Set("Origin", "https://web.example.org:8888")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		cookies := w.Result().Cookies()
		if w.Code != 200 || len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
			t.Fatal("proxy login failed", host, w.Code)
		}
		r = httptest.NewRequest("POST", "http://127.0.0.1:7891/api/state", nil)
		r.Header.Set("X-Navie", "1")
		r.Host = host
		r.AddCookie(cookies[0])
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal("state failed", host, w.Code)
		}
	}
}

func TestAllowedHostIPv6Normalization(t *testing.T) {
	prev := local
	local = false
	t.Cleanup(func() { local = prev })
	t.Setenv("NAVIE_HOST", "2001:db8::1")
	if !allowedHost("[2001:0db8::1]:9443") || allowedHost("[2001:db8::2]:9443") {
		t.Fatal("IPv6 canonical matching failed")
	}
}

func TestTrustedProxyClientIP(t *testing.T) {
	fixture(t)
	prev := local
	local = true
	t.Cleanup(func() { local = prev })
	pw, _ := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	set("admin", string(pw))

	makeReq := func(remote, xff, xri string) *http.Request {
		r := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Password":"wrong"}`))
		r.RemoteAddr = remote
		r.Header.Set("X-Navie", "1")
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		if xri != "" {
			r.Header.Set("X-Real-IP", xri)
		}
		return r
	}

	// Default (NAVIE_TRUST_PROXY unset): ignore forwarded headers.
	t.Setenv("NAVIE_TRUST_PROXY", "")
	if got := clientKey(makeReq("127.0.0.1:4000", "203.0.113.5", "203.0.113.6")); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 without trust proxy, got %q", got)
	}

	// Enabled + loopback peer: use rightmost non-loopback XFF (ignoring client-spoofed prefix).
	t.Setenv("NAVIE_TRUST_PROXY", "1")
	if got := clientKey(makeReq("127.0.0.1:4000", "1.2.3.4, 198.51.100.7", "203.0.113.6")); got != "198.51.100.7" {
		t.Fatalf("expected rightmost XFF 198.51.100.7, got %q", got)
	}
	if got := clientKey(makeReq("127.0.0.1:4000", "", "203.0.113.6")); got != "203.0.113.6" {
		t.Fatalf("expected X-Real-IP 203.0.113.6, got %q", got)
	}
	// Non-loopback peer must STILL ignore forwarded headers even if NAVIE_TRUST_PROXY=1.
	if got := clientKey(makeReq("192.0.2.99:4000", "198.51.100.7", "")); got != "192.0.2.99" {
		t.Fatalf("non-loopback peer must ignore XFF, got %q", got)
	}

	// Rate-limiting behind trusted local proxy isolates distinct clients.
	h := routes()
	for i := 0; i < 8; i++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, makeReq("127.0.0.1:4000", "198.51.100.10", ""))
	}
	// Client A (198.51.100.10) is locked out, Client B (198.51.100.20) can still log in.
	rA := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Password":"test-password"}`))
	rA.RemoteAddr = "127.0.0.1:4000"
	rA.Header.Set("X-Navie", "1")
	rA.Header.Set("X-Forwarded-For", "198.51.100.10")
	wA := httptest.NewRecorder()
	h.ServeHTTP(wA, rA)
	if wA.Code != 400 || !strings.Contains(wA.Body.String(), "登录尝试过多") {
		t.Fatalf("client A should be locked out: %d %s", wA.Code, wA.Body.String())
	}
	rB := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Password":"test-password"}`))
	rB.RemoteAddr = "127.0.0.1:4000"
	rB.Header.Set("X-Navie", "1")
	rB.Header.Set("X-Forwarded-For", "198.51.100.20")
	wB := httptest.NewRecorder()
	h.ServeHTTP(wB, rB)
	if wB.Code != 200 {
		t.Fatalf("client B should succeed: %d %s", wB.Code, wB.Body.String())
	}
	// Audit log records real forwarded client IP 198.51.100.20.
	logs := getAuditLogs()
	if len(logs) == 0 || logs[0].IP != "198.51.100.20" {
		t.Fatalf("expected audit IP 198.51.100.20, got %+v", logs)
	}
}
