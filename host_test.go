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
