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
		{"Lucky original host by default", "", "web.example.org:8888", 200},
		{"Cloudflare Tunnel domain by default", "", "panel.example.org", 200},
		{"Lucky target host", "", "127.0.0.1:7891", 200},
		{"loopback without port", "", "127.0.0.1", 200},
		{"IPv6 loopback", "", "[::1]:7891", 200},
		{"LAN single-label host", "", "nas:7891", 200},
		{"malformed host rejected", "", "bad host/evil", 403},
		{"invalid port rejected", "", "web.example.org:99999", 403},
		{"public host with explicit allowlist", "web.example.org:8888", "web.example.org:8888", 200},
		{"SSH fallback with allowlist", "web.example.org:8888", "localhost:7891", 200},
		{"different port blocked by allowlist", "web.example.org:8888", "web.example.org:9999", 403},
		{"other domain blocked by allowlist", "web.example.org:8888", "bad.example.org:8888", 403},
		{"default HTTPS allowlist", "web.example.org", "WEB.example.org", 200},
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
	pw, err := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err = set("admin", string(pw)); err != nil {
		t.Fatal(err)
	}
	h := routes()

	for _, tc := range []struct {
		name       string
		proxyEnv   string
		host       string
		origin     string
		xfProto    string
		cfVisitor  string
		wantSecure bool
	}{
		{"Lucky original host HTTPS (no config)", "", "web.example.org:8888", "https://web.example.org:8888", "https", "", true},
		{"Lucky target host HTTPS (no config)", "", "127.0.0.1:7891", "https://web.example.org:8888", "https", "", true},
		{"Lucky LAN HTTP (no config)", "", "192.168.1.10:8888", "http://192.168.1.10:8888", "http", "", false},
		{"Cloudflare Tunnel via CF-Visitor", "", "tunnel.example.org", "", "", `{"scheme":"https"}`, true},
		{"Cloudflare Tunnel via X-Forwarded-Proto", "", "tunnel.example.org", "", "https", "", true},
		{"Explicit NAVIE_PROXY_HOST", "web.example.org:8888", "web.example.org:8888", "", "", "", true},
		{"SSH tunnel plain HTTP", "", "127.0.0.1:7891", "http://127.0.0.1:7891", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NAVIE_PROXY_HOST", tc.proxyEnv)
			r := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"test-password"}`))
			r.Host = tc.host
			r.Header.Set("X-Navie", "1")
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.xfProto != "" {
				r.Header.Set("X-Forwarded-Proto", tc.xfProto)
			}
			if tc.cfVisitor != "" {
				r.Header.Set("CF-Visitor", tc.cfVisitor)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			cookies := w.Result().Cookies()
			if w.Code != 200 || len(cookies) != 1 || cookies[0].Secure != tc.wantSecure || !cookies[0].HttpOnly {
				t.Fatalf("login failed: code=%d cookies=%+v wantSecure=%v", w.Code, cookies, tc.wantSecure)
			}
			r2 := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/state", nil)
			r2.Header.Set("X-Navie", "1")
			r2.Host = tc.host
			r2.AddCookie(cookies[0])
			w2 := httptest.NewRecorder()
			h.ServeHTTP(w2, r2)
			if w2.Code != 200 {
				t.Fatalf("state failed: %d", w2.Code)
			}
		})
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

	makeReq := func(remote, cfIP, xff, xri string) *http.Request {
		r := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"wrong"}`))
		r.RemoteAddr = remote
		r.Header.Set("X-Navie", "1")
		if cfIP != "" {
			r.Header.Set("CF-Connecting-IP", cfIP)
		}
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		if xri != "" {
			r.Header.Set("X-Real-IP", xri)
		}
		return r
	}

	// Default (NAVIE_TRUST_PROXY unset): ignore forwarded headers including CF-Connecting-IP.
	t.Setenv("NAVIE_TRUST_PROXY", "")
	if got := clientKey(makeReq("127.0.0.1:4000", "203.0.113.9", "203.0.113.5", "203.0.113.6")); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 without trust proxy, got %q", got)
	}

	// Enabled + loopback peer: use only the final XFF hop.
	t.Setenv("NAVIE_TRUST_PROXY", "1")
	if got := clientKey(makeReq("127.0.0.1:4000", "203.0.113.9", "1.2.3.4, 198.51.100.7", "203.0.113.6")); got != "198.51.100.7" {
		t.Fatalf("expected final XFF hop, got %q", got)
	}
	if got := clientKey(makeReq("127.0.0.1:4000", "", "1.2.3.4, 198.51.100.7", "203.0.113.6")); got != "198.51.100.7" {
		t.Fatalf("expected rightmost XFF 198.51.100.7, got %q", got)
	}
	if got := clientKey(makeReq("127.0.0.1:4000", "", "", "203.0.113.6")); got != "127.0.0.1" {
		t.Fatalf("expected loopback without XFF, got %q", got)
	}
	// Non-loopback peer must STILL ignore forwarded headers even if NAVIE_TRUST_PROXY=1.
	if got := clientKey(makeReq("192.0.2.99:4000", "203.0.113.9", "198.51.100.7", "")); got != "192.0.2.99" {
		t.Fatalf("non-loopback peer must ignore forwarded headers, got %q", got)
	}

	// Rate-limiting behind trusted local proxy isolates distinct clients.
	h := routes()
	for i := 0; i < 8; i++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, makeReq("127.0.0.1:4000", "", "198.51.100.10", ""))
	}
	rA := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"test-password"}`))
	rA.RemoteAddr = "127.0.0.1:4000"
	rA.Header.Set("X-Navie", "1")
	rA.Header.Set("X-Forwarded-For", "198.51.100.10")
	wA := httptest.NewRecorder()
	h.ServeHTTP(wA, rA)
	if wA.Code != 400 || !strings.Contains(wA.Body.String(), "登录尝试过多") {
		t.Fatalf("client A should be locked out: %d %s", wA.Code, wA.Body.String())
	}
	rB := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"test-password"}`))
	rB.RemoteAddr = "127.0.0.1:4000"
	rB.Header.Set("X-Navie", "1")
	rB.Header.Set("X-Forwarded-For", "198.51.100.20")
	wB := httptest.NewRecorder()
	h.ServeHTTP(wB, rB)
	if wB.Code != 200 {
		t.Fatalf("client B should succeed: %d %s", wB.Code, wB.Body.String())
	}
	logs := getAuditLogs()
	if len(logs) == 0 || logs[0].IP != "198.51.100.20" {
		t.Fatalf("expected audit IP 198.51.100.20, got %+v", logs)
	}
}
