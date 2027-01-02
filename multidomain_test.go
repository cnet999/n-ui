package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMultiDomainRenderValidateAndPerDomainSites(t *testing.T) {
	fixture(t)
	origService, origRunning := service, running
	defer func() { service, running = origService, origRunning }()

	// 1) Single-domain config renders without @site_0/handle blocks (100% backward compatible).
	single := Config{
		Domain:   "a.example.com",
		Port:     443,
		QUIC:     true,
		Cert:     "auto",
		Mode:     "template",
		Site:     "studio",
		Title:    "Primary",
		Accounts: []Account{{ID: "u1", Name: "alice", Password: "alice-password-1234", Enabled: true}},
	}
	singleCaddy := string(render(single, strings.Repeat("a", 48)))
	if strings.Contains(singleCaddy, "@site_") || strings.Contains(singleCaddy, "handle {") {
		t.Fatalf("single-domain Caddyfile should not emit handle blocks:\n%s", singleCaddy)
	}

	// 2) Multi-domain with independent template, static HTML (zip), reverse proxy, and inherit modes.
	zipID := strings.Repeat("c", 48)
	if err := os.MkdirAll("public/"+zipID, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("public/"+zipID+"/index.html", []byte("<h1>Static C</h1>"), 0640); err != nil {
		t.Fatal(err)
	}

	multi := single
	multi.ExtraDomains = []DomainSite{
		{Domain: "B.Example.NET", Mode: "template", Site: "journal", Title: "Site B", Description: "Custom B"},
		{Domain: "c.example.org", Mode: "zip", Bundle: zipID},
		{Domain: "d.example.io", Mode: "reverse", Upstream: "https://upstream.example.com"},
		{Domain: "e.example.com", Mode: "inherit"},
	}
	if err := validate(multi); err != nil {
		t.Fatalf("valid multi-domain config rejected: %v", err)
	}

	primaryID, err := publish(multi)
	if err != nil {
		t.Fatal(err)
	}
	siteB, err := publishSite("journal", "Site B", "Custom B")
	if err != nil {
		t.Fatal(err)
	}
	rendered := renderWithSites(multi, primaryID, map[string]string{"b.example.net": siteB})
	s := string(rendered)

	wantHeader := ":443, a.example.com:443, b.example.net:443, c.example.org:443, d.example.io:443, e.example.com:443 {"
	if !strings.Contains(s, wantHeader) {
		t.Fatalf("missing multi-domain site header %q:\n%s", wantHeader, s)
	}
	fpIdx := strings.Index(s, "forward_proxy {")
	site0Idx := strings.Index(s, "@site_0 host b.example.net")
	site1Idx := strings.Index(s, "@site_1 host c.example.org")
	site2Idx := strings.Index(s, "@site_2 host d.example.io")
	defIdx := strings.Index(s, "  handle {\n")
	if fpIdx < 0 || site0Idx < 0 || site1Idx < 0 || site2Idx < 0 || defIdx < 0 {
		t.Fatalf("missing expected route sections:\n%s", s)
	}
	if !(fpIdx < site0Idx && site0Idx < site1Idx && site1Idx < site2Idx && site2Idx < defIdx) {
		t.Fatalf("forward_proxy MUST precede all host handles and default fallback:\n%s", s)
	}
	if strings.Contains(s, "host e.example.com") {
		t.Fatalf("inherit extra domain should fall through to default handle:\n%s", s)
	}
	if !strings.Contains(s, "header_up Host {upstream_hostport}") {
		t.Fatalf("external reverse proxy for extra domain missing Host rewrite:\n%s", s)
	}

	// extractSiteIDs recovers primary and per-domain public hashes accurately.
	gotPrimary, gotExtras := extractSiteIDs(rendered)
	if gotPrimary != primaryID || gotExtras["b.example.net"] != siteB || gotExtras["c.example.org"] != zipID {
		t.Fatalf("extractSiteIDs mismatch: primary=%q extras=%+v", gotPrimary, gotExtras)
	}

	// syncCoreCaddyfile on account expiry preserves every extra domain's site & hashes.
	_ = os.Mkdir("core", 0750)
	_ = atomic(conf, rendered, 0640)
	multi.Accounts[0].Expires = time.Now().Add(-time.Minute).Format(time.RFC3339)
	raw, _ := json.Marshal(multi)
	if err := commitConfig(raw, nil); err != nil {
		t.Fatal(err)
	}
	running = func() bool { return false }
	service = func(string) error { return nil }
	if err := syncCoreBeforeStart(true); err != nil {
		t.Fatalf("syncCoreBeforeStart failed on multi-domain config: %v", err)
	}
	synced, _ := os.ReadFile(conf)
	if strings.Contains(string(synced), "basic_auth alice") {
		t.Fatalf("expired account remained in multi-domain Caddyfile:\n%s", string(synced))
	}
	p2, e2 := extractSiteIDs(synced)
	if p2 != primaryID || e2["b.example.net"] != siteB || e2["c.example.org"] != zipID {
		t.Fatalf("syncCoreBeforeStart lost per-domain sites: primary=%q extras=%+v", p2, e2)
	}

	// Validation rejection cases: duplicate domain, reverse loopback to extra domain, >10 domains.
	dup := single
	dup.ExtraDomains = []DomainSite{{Domain: "a.example.com"}}
	if err := validate(dup); err == nil {
		t.Fatal("duplicate extra domain should be rejected")
	}
	loop := single
	loop.ExtraDomains = []DomainSite{{Domain: "b.example.net", Mode: "reverse", Upstream: "https://b.example.net:443"}}
	if err := validate(loop); err == nil {
		t.Fatal("reverse proxy loopback to extra domain on proxy port should be rejected")
	}
	tooMany := single
	for i := 1; i <= 10; i++ {
		tooMany.ExtraDomains = append(tooMany.ExtraDomains, DomainSite{Domain: fmt.Sprintf("n%d.example.com", i)})
	}
	if err := validate(tooMany); err == nil {
		t.Fatal("more than 10 total domains should be rejected")
	}
}

func writeSelfSignedSAN(t *testing.T, dir string, dnsNames []string) (chainPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		DNSNames:     dnsNames,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	chainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	chainPath = filepath.Join(dir, "fullchain.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(chainPath, chainPEM, 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0640); err != nil {
		t.Fatal(err)
	}
	return chainPath, keyPath
}

func TestMultiDomainSANCheckAndBackupDraft(t *testing.T) {
	fixture(t)
	// Verify SAN matching directly via x509 + checkPair helper logic, and backup draft on missing extra zip.
	c := Config{
		Domain: "a.example.com",
		Port:   443,
		Cert:   "auto",
		Mode:   "template",
		Site:   "studio",
		Title:  "Main",
		ExtraDomains: []DomainSite{
			{Domain: "b.example.net", Mode: "zip", Bundle: strings.Repeat("d", 48)},
		},
		Accounts: []Account{{ID: "acc1", Name: "alice", Password: "alice-password-1234", Enabled: true}},
	}
	bk := BackupPayload{
		Format:    "navie-backup",
		Version:   "1.10.0",
		Config:    c,
		PanelPath: "/",
		SHA256:    backupDigest(c, "/"),
	}
	raw, _ := json.Marshal(bk)
	res, err := restoreBackup(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("restoreBackup failed: %v", err)
	}
	if res["draft"] != true {
		t.Fatalf("expected draft when extra domain zip missing: %+v", res)
	}
	notes := res["notes"].([]string)
	foundNote := false
	for _, n := range notes {
		if strings.Contains(n, "b.example.net") {
			foundNote = true
		}
	}
	if !foundNote {
		t.Fatalf("expected draft note mentioning missing extra domain b.example.net, got %v", notes)
	}

	// Verify SAN cert covers a.example.com + b.example.net but rejects uncovered c.example.org.
	certDir := t.TempDir()
	chain, key := writeSelfSignedSAN(t, certDir, []string{"a.example.com", "b.example.net"})
	_ = key
	rawPEM, _ := os.ReadFile(chain)
	blk, _ := pem.Decode(rawPEM)
	crt, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := crt.VerifyHostname("a.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := crt.VerifyHostname("b.example.net"); err != nil {
		t.Fatal(err)
	}
	if err := crt.VerifyHostname("c.example.org"); err == nil {
		t.Fatal("uncovered domain should fail SAN verification")
	}
}

func TestCloudflareTokenOnlyDNSValidation(t *testing.T) {
	fixture(t)
	origAcme := acmeHome
	defer func() { acmeHome = origAcme }()

	mockAcme := t.TempDir()
	if err := os.MkdirAll(filepath.Join(mockAcme, "dnsapi"), 0750); err != nil {
		t.Fatal(err)
	}
	// Mirror the exact option declarations from acme.sh 3.1.8 dnsapi/dns_cf.sh.
	dnsCF := `#!/usr/bin/env sh
dns_cf_info='CloudFlare
Options:
 CF_Key API Key
 CF_Email Your account email
OptionsAlt:
 CF_Token API Token
 CF_Account_ID Account ID
 CF_Zone_ID Zone ID. Optional.
'
CF_Token="${CF_Token:-$(_readaccountconf_mutable CF_Token)}"
CF_Account_ID="${CF_Account_ID:-$(_readaccountconf_mutable CF_Account_ID)}"
CF_Zone_ID="${CF_Zone_ID:-$(_readaccountconf_mutable CF_Zone_ID)}"
`
	if err := os.WriteFile(filepath.Join(mockAcme, "dnsapi", "dns_cf.sh"), []byte(dnsCF), 0644); err != nil {
		t.Fatal(err)
	}
	acmeHome = mockAcme

	runReq := func(payload map[string]any) (any, error) {
		b, _ := json.Marshal(payload)
		return startDNS(httptest.NewRequest("POST", "/api/dns", bytes.NewReader(b)))
	}

	// 1) Empty credentials must be rejected with clear CF_Token prompt.
	if _, err := runReq(map[string]any{
		"Domain":      "a.example.com",
		"Email":       "ops@example.com",
		"Provider":    "cf",
		"Credentials": map[string]string{},
	}); err == nil || !strings.Contains(err.Error(), "CF_Token") {
		t.Fatalf("expected CF_Token error on empty creds, got %v", err)
	}

	// 2) Only CF_Account_ID without CF_Token must be rejected.
	if _, err := runReq(map[string]any{
		"Domain":      "a.example.com",
		"Email":       "ops@example.com",
		"Provider":    "cf",
		"Credentials": map[string]string{"CF_Account_ID": "0123456789abcdef"},
	}); err == nil || !strings.Contains(err.Error(), "CF_Token") {
		t.Fatalf("expected CF_Token required error, got %v", err)
	}

	// 3) Multiple different root domains + single CF_Zone_ID must be rejected.
	if _, err := runReq(map[string]any{
		"Domain":      "a.example.com",
		"Domains":     []string{"a.example.com", "b.other.org"},
		"Email":       "ops@example.com",
		"Provider":    "cf",
		"Credentials": map[string]string{"CF_Token": "tok-123456", "CF_Zone_ID": "zone-1"},
	}); err == nil || !strings.Contains(err.Error(), "CF_Zone_ID") {
		t.Fatalf("expected multi-root CF_Zone_ID error, got %v", err)
	}

	// 4) ONLY CF_Token (no CF_Account_ID, no CF_Zone_ID) with multiple domains MUST pass startDNS validation!
	res, err := runReq(map[string]any{
		"Domain":      "a.example.com",
		"Domains":     []string{"a.example.com", "b.other.org"},
		"Email":       "ops@example.com",
		"Provider":    "cf",
		"Wildcard":    true,
		"Credentials": map[string]string{"CF_Token": "tok-only-valid-123"},
	})
	if err != nil {
		t.Fatalf("CF_Token-only multi-domain startDNS should succeed validation, got %v", err)
	}
	if res == nil {
		t.Fatal("expected async TaskStatus")
	}
	// Wait briefly for the background mock acme.sh call to finish so TempDir cleanup is clean.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := getTask(); st == nil || !st.Running {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestMultiDomainExportAndSubscriptions(t *testing.T) {
	fixture(t)
	local = true
	if err := resetAdminCLI("admin", []byte("multidomain-export-123")); err != nil {
		t.Fatal(err)
	}
	cfg, _ := current()
	cfg.Domain = "a.example.com"
	cfg.Port = 8443
	cfg.QUIC = true
	cfg.ExtraDomains = []DomainSite{{Domain: "b.example.net", Mode: "inherit"}}
	cfg.Accounts = []Account{{ID: "md1", Name: "alice", Password: "alice-password-1234", Remark: "手机", Enabled: true}}
	raw, _ := json.Marshal(cfg)
	if err := commitConfig(raw, nil); err != nil {
		t.Fatal(err)
	}

	h := routes()
	post := func(path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/"+path, strings.NewReader(body))
		req.Header.Set("X-Navie", "1")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	lw := post("login", `{"Username":"admin","Password":"multidomain-export-123"}`, nil)
	cookie := lw.Result().Cookies()[0]

	// Generic export for extra domain b.example.net
	wg := post("export?name=alice&proto=https&host=b.example.net", "", cookie)
	if wg.Code != 200 {
		t.Fatalf("generic export for extra domain failed: %d %s", wg.Code, wg.Body.String())
	}
	var genRes struct {
		Host    string   `json:"host"`
		Domains []string `json:"domains"`
		URI     string   `json:"uri"`
		Proxy   string   `json:"proxy"`
	}
	_ = json.Unmarshal(wg.Body.Bytes(), &genRes)
	if genRes.Host != "b.example.net" || len(genRes.Domains) != 2 || !strings.Contains(genRes.URI, "@b.example.net:8443") || !strings.Contains(genRes.Proxy, "@b.example.net:8443") {
		t.Fatalf("unexpected generic multi-domain export: %+v", genRes)
	}

	// Unknown host rejected with 400.
	if wBad := post("export?name=alice&proto=https&host=evil.example.org", "", cookie); wBad.Code != 400 {
		t.Fatalf("expected 400 for unknown host, got %d", wBad.Code)
	}

	// sing-box export for b.example.net + QUIC with external origin
	origin := "https://panel.example.org:8888"
	wsb := post("export?name=alice&proto=quic&format=singbox&host=b.example.net&origin="+url.QueryEscape(origin), "", cookie)
	if wsb.Code != 200 {
		t.Fatalf("sing-box multi-domain export failed: %d %s", wsb.Code, wsb.Body.String())
	}
	var sbRes struct {
		Host      string          `json:"host"`
		Domains   []string        `json:"domains"`
		URI       string          `json:"uri"`
		RemoteURL string          `json:"remoteUrl"`
		QR        []string        `json:"qr"`
		Singbox   json.RawMessage `json:"singbox"`
	}
	_ = json.Unmarshal(wsb.Body.Bytes(), &sbRes)
	if sbRes.Host != "b.example.net" || !strings.Contains(sbRes.RemoteURL, "host=b.example.net") || !strings.Contains(sbRes.RemoteURL, "proto=quic") {
		t.Fatalf("unexpected sing-box multi-domain metadata: %+v", sbRes)
	}
	decoded, err := decodeQRForTest(sbRes.QR)
	if err != nil || decoded != sbRes.URI {
		t.Fatalf("sing-box multi-domain QR decode failed: %q (%v)", decoded, err)
	}
	var sbDoc map[string]any
	_ = json.Unmarshal(sbRes.Singbox, &sbDoc)
	outbounds := sbDoc["outbounds"].([]any)
	// selector + 4 nodes (2 domains * 2 protocols) + direct = 6
	if len(outbounds) != 6 {
		t.Fatalf("expected 6 outbounds (selector + 4 nodes + direct), got %d", len(outbounds))
	}
	sel := outbounds[0].(map[string]any)
	if sel["default"] != "手机 · b.example.net · QUIC" {
		t.Fatalf("expected default node for b.example.net QUIC, got %+v", sel["default"])
	}

	// Fetch live Clash YAML and sing-box JSON remote subscription URLs
	u, _ := url.Parse(sbRes.RemoteURL)
	baseTokenPath := strings.TrimSuffix(u.Path, ".json")

	clashW := httptest.NewRecorder()
	h.ServeHTTP(clashW, httptest.NewRequest("GET", "https://panel.example.org:8888"+baseTokenPath, nil))
	if clashW.Code != 200 || !strings.Contains(clashW.Body.String(), "a.example.com") || !strings.Contains(clashW.Body.String(), "b.example.net") {
		t.Fatalf("Clash multi-domain subscription missing domains: %d %s", clashW.Code, clashW.Body.String())
	}

	sbW := httptest.NewRecorder()
	h.ServeHTTP(sbW, httptest.NewRequest("GET", "https://panel.example.org:8888"+u.RequestURI(), nil))
	if sbW.Code != 200 {
		t.Fatalf("sing-box remote subscription failed: %d %s", sbW.Code, sbW.Body.String())
	}
	var remoteDoc map[string]any
	_ = json.Unmarshal(sbW.Body.Bytes(), &remoteDoc)
	if remoteDoc["outbounds"].([]any)[0].(map[string]any)["default"] != "手机 · b.example.net · QUIC" {
		t.Fatalf("remote sing-box subscription did not honor ?host=b.example.net&proto=quic: %s", sbW.Body.String())
	}

	// Plaintext HTTP via reverse proxy (X-Forwarded-Proto: http / CF-Visitor http) MUST be rejected with 403!
	plainReq1 := httptest.NewRequest("GET", "http://panel.example.org:8888"+baseTokenPath, nil)
	plainReq1.Header.Set("X-Forwarded-Proto", "http")
	plainW1 := httptest.NewRecorder()
	h.ServeHTTP(plainW1, plainReq1)
	if plainW1.Code != 403 {
		t.Fatalf("expected 403 when X-Forwarded-Proto=http on subscription, got %d", plainW1.Code)
	}
	plainReq2 := httptest.NewRequest("GET", "http://panel.example.org:8888"+u.RequestURI(), nil)
	plainReq2.Header.Set("CF-Visitor", `{"scheme":"http"}`)
	plainW2 := httptest.NewRecorder()
	h.ServeHTTP(plainW2, plainReq2)
	if plainW2.Code != 403 {
		t.Fatalf("expected 403 when CF-Visitor scheme=http on subscription, got %d", plainW2.Code)
	}
	httpsProxyReq := httptest.NewRequest("GET", "http://panel.example.org:8888"+baseTokenPath, nil)
	httpsProxyReq.Header.Set("X-Forwarded-Proto", "https")
	httpsProxyW := httptest.NewRecorder()
	h.ServeHTTP(httpsProxyW, httpsProxyReq)
	if httpsProxyW.Code != 200 {
		t.Fatalf("expected 200 when X-Forwarded-Proto=https on local reverse proxy, got %d", httpsProxyW.Code)
	}
}

func TestConcurrentLoginRateLimitAndIPv6Subnet(t *testing.T) {
	fixture(t)
	local = true
	t.Setenv("NAVIE_TRUST_PROXY", "1")
	pw, _ := json.Marshal("correct-admin-pass-123")
	_ = pw
	if err := resetAdminCLI("admin", []byte("correct-admin-pass-123")); err != nil {
		t.Fatal(err)
	}
	h := routes()

	// 1) Launch 32 concurrent failed login requests from a single IP at the exact same instant.
	// Pre-reservation MUST ensure at most 8 evaluate credentials and at least 24 get rate-limited immediately.
	const burst = 32
	start := make(chan struct{})
	codes := make(chan string, burst)
	for i := 0; i < burst; i++ {
		go func() {
			<-start
			req := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"wrong-password-attempt"}`))
			req.RemoteAddr = "127.0.0.1:50000"
			req.Header.Set("X-Navie", "1")
			req.Header.Set("X-Forwarded-For", "198.51.100.77")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			codes <- w.Body.String()
		}()
	}
	close(start)
	evaluated, limited := 0, 0
	for i := 0; i < burst; i++ {
		body := <-codes
		switch {
		case strings.Contains(body, "用户名或口令错误"):
			evaluated++
		case strings.Contains(body, "登录尝试过多"):
			limited++
		default:
			t.Fatalf("unexpected concurrent login response: %q", body)
		}
	}
	if evaluated != maxLoginAttemptsPerMin || limited != burst-maxLoginAttemptsPerMin {
		t.Fatalf("TOCTOU rate-limit leak: evaluated=%d (want %d), limited=%d (want %d)",
			evaluated, maxLoginAttemptsPerMin, limited, burst-maxLoginAttemptsPerMin)
	}

	// 2) IPv6 /64 subnet grouping: 8 failures from 8 different /128 hosts in 2001:db8:1111:2222::/64 lock out the 9th host.
	for i := 1; i <= 8; i++ {
		req := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"wrong"}`))
		req.RemoteAddr = "127.0.0.1:50000"
		req.Header.Set("X-Navie", "1")
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("2001:db8:1111:2222::%x", i))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "用户名或口令错误") {
			t.Fatalf("IPv6 attempt %d unexpected: %d %s", i, w.Code, w.Body.String())
		}
	}
	reqBlocked6 := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"correct-admin-pass-123"}`))
	reqBlocked6.RemoteAddr = "127.0.0.1:50000"
	reqBlocked6.Header.Set("X-Navie", "1")
	reqBlocked6.Header.Set("X-Forwarded-For", "2001:db8:1111:2222::9999")
	wBlocked6 := httptest.NewRecorder()
	h.ServeHTTP(wBlocked6, reqBlocked6)
	if wBlocked6.Code != 400 || !strings.Contains(wBlocked6.Body.String(), "登录尝试过多") {
		t.Fatalf("expected IPv6 /64 sibling address locked out, got %d %s", wBlocked6.Code, wBlocked6.Body.String())
	}

	// Distinct IPv6 /64 subnet logs in normally.
	reqOther6 := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"correct-admin-pass-123"}`))
	reqOther6.RemoteAddr = "127.0.0.1:50000"
	reqOther6.Header.Set("X-Navie", "1")
	reqOther6.Header.Set("X-Forwarded-For", "2001:db8:1111:3333::1")
	wOther6 := httptest.NewRecorder()
	h.ServeHTTP(wOther6, reqOther6)
	if wOther6.Code != 200 {
		t.Fatalf("distinct IPv6 /64 blocked: %d %s", wOther6.Code, wOther6.Body.String())
	}
}

func TestTOTPReplayPreventionAndCookieLifecycle(t *testing.T) {
	fixture(t)
	local = true
	if err := resetAdminCLI("admin", []byte("replay-guard-pass-123")); err != nil {
		t.Fatal(err)
	}
	h := routes()
	post := func(target, body, ip string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "http://127.0.0.1:7891"+target, strings.NewReader(body))
		req.RemoteAddr = ip + ":51000"
		req.Header.Set("X-Navie", "1")
		for _, ck := range cookies {
			if ck != nil {
				req.AddCookie(ck)
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// Enable 2FA.
	lw := post("/api/login", `{"Username":"admin","Password":"replay-guard-pass-123"}`, "192.0.2.10")
	c1 := lw.Result().Cookies()[0]
	sw := post("/api/totp/setup", "{}", "192.0.2.10", c1)
	var setup struct{ Secret string }
	_ = json.Unmarshal(sw.Body.Bytes(), &setup)
	curStep := time.Now().Unix() / 30
	code0, _ := totpCodeAt(setup.Secret, curStep-1)
	ew := post("/api/totp/enable", `{"Code":"`+code0+`"}`, "192.0.2.10", c1)
	if ew.Code != 200 {
		t.Fatalf("totp/enable failed: %d %s", ew.Code, ew.Body.String())
	}

	// First login with code0 (step = curStep-1) succeeds; immediate replay of code0 MUST fail!
	l1 := post("/api/login", `{"Username":"admin","Password":"replay-guard-pass-123","Code":"`+code0+`"}`, "192.0.2.11")
	if l1.Code != 200 {
		t.Fatalf("first 2FA login failed: %d %s", l1.Code, l1.Body.String())
	}
	lReplay := post("/api/login", `{"Username":"admin","Password":"replay-guard-pass-123","Code":"`+code0+`"}`, "192.0.2.12")
	if lReplay.Code != 400 || !strings.Contains(lReplay.Body.String(), "已使用") {
		t.Fatalf("expected replayed TOTP rejected, got %d %s", lReplay.Code, lReplay.Body.String())
	}

	// Next 30s step (curStep) succeeds once, even under parallel race at the exact same instant!
	code1, _ := totpCodeAt(setup.Secret, curStep)
	raceStart := make(chan struct{})
	raceCodes := make(chan int, 2)
	for idx := 0; idx < 2; idx++ {
		ip := fmt.Sprintf("192.0.2.%d", 20+idx)
		go func(clientIP string) {
			<-raceStart
			w := post("/api/login", `{"Username":"admin","Password":"replay-guard-pass-123","Code":"`+code1+`"}`, clientIP)
			raceCodes <- w.Code
		}(ip)
	}
	close(raceStart)
	rc1, rc2 := <-raceCodes, <-raceCodes
	if !((rc1 == 200 && rc2 == 400) || (rc1 == 400 && rc2 == 200)) {
		t.Fatalf("parallel TOTP replay race must allow at most one 200, got %d and %d", rc1, rc2)
	}

	// Cookie shadowing protection: stale dead cookie placed BEFORE live cookie must NOT block access.
	liveCookie := l1.Result().Cookies()[0]
	staleCookie := &http.Cookie{Name: "navie", Value: "dead-old-path-session"}
	if w := post("/api/state", "", "192.0.2.11", staleCookie, liveCookie); w.Code != 200 {
		t.Fatalf("stale cookie shadowed valid cookie: %d %s", w.Code, w.Body.String())
	}

	// Changing panel path expires old cookie path while issuing new cookie path.
	wPath := post("/api/settings/path", `{"Path":"/ops-room/"}`, "192.0.2.11", liveCookie)
	if wPath.Code != 200 {
		t.Fatalf("settings/path failed: %d %s", wPath.Code, wPath.Body.String())
	}
	var sawNewPath, sawExpiredRoot bool
	for _, ck := range wPath.Result().Cookies() {
		if ck.Path == "/ops-room/" && ck.Value == liveCookie.Value && ck.MaxAge >= 0 {
			sawNewPath = true
		}
		if ck.Path == "/" && ck.MaxAge < 0 {
			sawExpiredRoot = true
		}
	}
	if !sawNewPath || !sawExpiredRoot {
		t.Fatalf("expected new path cookie + expired old path cookie, got %+v", wPath.Result().Cookies())
	}

	// Direct DB update (simulating CLI `panel reset-path` without service restart) takes effect immediately.
	if err := set("panel_path", ""); err != nil {
		t.Fatal(err)
	}
	if w := post("/api/state", "", "192.0.2.11", liveCookie); w.Code != 200 {
		t.Fatalf("live panel_path DB sync failed without restart: %d %s", w.Code, w.Body.String())
	}

	// Logout clears browser cookies via MaxAge < 0.
	wOut := post("/api/logout", "", "192.0.2.11", liveCookie)
	if wOut.Code != 200 || len(wOut.Result().Cookies()) == 0 || wOut.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatalf("logout did not expire browser cookie: %d %+v", wOut.Code, wOut.Result().Cookies())
	}
}

func TestBuildACMESANsWildcardNoOverlapAndSelfHeal(t *testing.T) {
	// 1) Verify buildACMESANs never produces Boulder wildcard overlap and covers every domain via x509.VerifyHostname.
	cases := []struct {
		name     string
		domains  []string
		wildcard bool
		wantMain string
		wantSANs []string
	}{
		{
			name:     "apex-plus-subdomain-wildcard",
			domains:  []string{"example.com", "node1.example.com"},
			wildcard: true,
			wantMain: "example.com",
			wantSANs: []string{"example.com", "*.example.com"},
		},
		{
			name:     "subdomain-first-then-apex-wildcard",
			domains:  []string{"node1.example.com", "example.com"},
			wildcard: true,
			wantMain: "example.com",
			wantSANs: []string{"example.com", "*.example.com"},
		},
		{
			name:     "two-sibling-subdomains-wildcard",
			domains:  []string{"a.example.com", "b.example.com"},
			wildcard: true,
			wantMain: "a.example.com",
			wantSANs: []string{"a.example.com", "*.a.example.com", "b.example.com", "*.b.example.com"},
		},
		{
			name:     "three-tier-hierarchy-wildcard",
			domains:  []string{"example.com", "node1.example.com", "deep.node1.example.com"},
			wildcard: true,
			wantMain: "example.com",
			wantSANs: []string{"example.com", "*.example.com", "*.node1.example.com"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mainDom, sans := buildACMESANs(tc.domains, tc.wildcard)
			if mainDom != tc.wantMain || strings.Join(sans, ",") != strings.Join(tc.wantSANs, ",") {
				t.Fatalf("got main=%q sans=%v, want main=%q sans=%v", mainDom, sans, tc.wantMain, tc.wantSANs)
			}
			// Prove zero Let's Encrypt Boulder checkWildcardOverlap conflicts AND 100% x509 VerifyHostname coverage!
			wildPresent := map[string]bool{}
			for _, s := range sans {
				if strings.HasPrefix(s, "*.") {
					wildPresent[s] = true
				}
			}
			for _, s := range sans {
				if !strings.HasPrefix(s, "*.") && wildPresent[wildcardParent(s)] {
					t.Fatalf("Boulder wildcard overlap violation: %q coexists with %q in %v", s, wildcardParent(s), sans)
				}
			}
			dir := t.TempDir()
			chain, _ := writeSelfSignedSAN(t, dir, sans)
			rawPEM, _ := os.ReadFile(chain)
			blk, _ := pem.Decode(rawPEM)
			crt, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range tc.domains {
				if err := crt.VerifyHostname(d); err != nil {
					t.Fatalf("generated SANs %v failed to cover input domain %q: %v", sans, d, err)
				}
			}
		})
	}

	// 2) Verify scrubAcmeAccountConf strips poisoned SAVED_CF_Account_ID & SAVED_CF_Zone_ID when left empty.
	mockHome := t.TempDir()
	accConf := filepath.Join(mockHome, "account.conf")
	initialConf := strings.Join([]string{
		"ACCOUNT_EMAIL='ops@example.com'",
		"SAVED_CF_Token='old-token'",
		"SAVED_CF_Account_ID='wrong-email@example.com'",
		"CF_Account_ID='wrong-email@example.com'",
		"SAVED_CF_Zone_ID='single-zone-123'",
		"export SAVED_CF_Key='legacy-global-key'",
		"USER_PATH='/usr/local/bin'",
	}, "\n") + "\n"
	if err := os.WriteFile(accConf, []byte(initialConf), 0600); err != nil {
		t.Fatal(err)
	}
	stale := cloudflareStaleKeys(map[string]string{"CF_Token": "new-scoped-token"})
	if err := scrubAcmeAccountConf(mockHome, stale); err != nil {
		t.Fatalf("scrubAcmeAccountConf failed: %v", err)
	}
	cleanedBytes, _ := os.ReadFile(accConf)
	cleanedStr := string(cleanedBytes)
	for _, banned := range []string{"CF_Account_ID", "CF_Zone_ID", "CF_Key"} {
		if strings.Contains(cleanedStr, banned) {
			t.Fatalf("stale key %s survived account.conf scrub:\n%s", banned, cleanedStr)
		}
	}
	if !strings.Contains(cleanedStr, "ACCOUNT_EMAIL='ops@example.com'") || !strings.Contains(cleanedStr, "SAVED_CF_Token='old-token'") {
		t.Fatalf("unrelated keys stripped from account.conf:\n%s", cleanedStr)
	}
}

func TestExtraDomainStaticBundlePreservedAcrossModeSwitch(t *testing.T) {
	fixture(t)
	origService, origRunning, origHealth, origFree, origUDP := service, running, health, portFree, udpPortFree
	defer func() {
		service, running, health, portFree, udpPortFree = origService, origRunning, origHealth, origFree, origUDP
	}()
	_ = os.Mkdir("core", 0750)
	_ = atomic("core/caddy", []byte("bin"), 0750)
	running = func() bool { return true }
	portFree = func(int) bool { return true }
	udpPortFree = func(int) bool { return true }
	service = func(string) error { return nil }
	health = func(Config) error { return nil }

	extraBundle := strings.Repeat("e", 48)
	bundleDir := filepath.Join("public", extraBundle)
	if err := os.MkdirAll(bundleDir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "index.html"), []byte("<h1>Extra Static</h1>"), 0640); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-30 * time.Minute)
	_ = os.Chtimes(bundleDir, oldTime, oldTime)

	// Switch extra domain temporarily to "template" while retaining Bundle reference -> gcPublic MUST NOT delete extraBundle!
	cfg, _ := current()
	cfg.Domain = "a.example.com"
	cfg.ExtraDomains = []DomainSite{{
		Domain: "b.example.net",
		Mode:   "template",
		Site:   "studio",
		Title:  "Temp Template",
		Bundle: extraBundle,
	}}
	if _, err := apply(cfg); err != nil {
		t.Fatalf("apply with extra template mode failed: %v", err)
	}
	if !exists(filepath.Join(bundleDir, "index.html")) {
		t.Fatal("gcPublic deleted extra domain's saved Bundle while temporarily in template mode")
	}
	// Switching back to "zip" succeeds cleanly!
	cfg.ExtraDomains[0].Mode = "zip"
	if _, err := apply(cfg); err != nil {
		t.Fatalf("switching extra domain back to zip failed: %v", err)
	}
}

func TestSystemdIsolationAndScriptChecksums(t *testing.T) {
	for _, unit := range []string{"navie-core.service", "navie-check.service", "navie-validate.service", "navie-inspect.service"} {
		raw, err := os.ReadFile(unit)
		if err != nil {
			t.Fatalf("read %s: %v", unit, err)
		}
		s := string(raw)
		if !strings.Contains(s, "-/etc/navie/panel") || !strings.Contains(s, "-/etc/navie/panel.env") {
			t.Fatalf("%s missing /etc/navie/panel isolation in InaccessiblePaths:\n%s", unit, s)
		}
	}
	naiveScript, err := os.ReadFile("naive")
	if err != nil {
		t.Fatalf("read naive: %v", err)
	}
	ns := string(naiveScript)
	if !strings.Contains(ns, "86aaff8ad8b4fd1c93a3fd376d2f7a90640d904fd84ccb28fdb60bdd72a1a3a7  acme.tar.gz") ||
		!strings.Contains(ns, "sha256sum -c -") ||
		!strings.Contains(ns, "--proto '=https'") {
		t.Fatalf("naive script missing acme.sh SHA-256 verification or HTTPS proto enforcement")
	}
}

func TestSameOriginAPIGuardAndReferrerPolicy(t *testing.T) {
	fixture(t)
	prev := local
	local = true
	t.Cleanup(func() { local = prev })
	if err := resetAdminCLI("admin", []byte("origin-guard-pass-123")); err != nil {
		t.Fatal(err)
	}
	h := routes()

	// HTML response includes Referrer-Policy: no-referrer.
	gw := httptest.NewRecorder()
	h.ServeHTTP(gw, httptest.NewRequest("GET", "http://127.0.0.1:7891/", nil))
	if gw.Code != 200 || gw.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("expected Referrer-Policy=no-referrer on HTML, got %d %q", gw.Code, gw.Header().Get("Referrer-Policy"))
	}

	// Cross-site and sibling same-site Sec-Fetch-Site headers MUST be rejected with 403 even with X-Navie: 1!
	for _, badSFS := range []string{"cross-site", "same-site"} {
		req := httptest.NewRequest("POST", "http://panel.example.org/api/login", strings.NewReader(`{"Username":"admin","Password":"origin-guard-pass-123"}`))
		req.Host = "panel.example.org"
		req.Header.Set("X-Navie", "1")
		req.Header.Set("Sec-Fetch-Site", badSFS)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 403 {
			t.Fatalf("expected 403 for Sec-Fetch-Site=%s, got %d", badSFS, w.Code)
		}
	}

	// Mismatched sibling-subdomain Origin MUST be rejected with 403!
	for _, badOrigin := range []string{"https://node1.example.org", "null", "https://panel.example.org:9443"} {
		req := httptest.NewRequest("POST", "http://panel.example.org/api/login", strings.NewReader(`{"Username":"admin","Password":"origin-guard-pass-123"}`))
		req.Host = "panel.example.org"
		req.Header.Set("X-Navie", "1")
		req.Header.Set("Origin", badOrigin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 403 {
			t.Fatalf("expected 403 for mismatched Origin=%q against Host=panel.example.org, got %d", badOrigin, w.Code)
		}
	}

	// Matching Origin + Sec-Fetch-Site: same-origin succeeds (including Lucky target-Host rewrite to 127.0.0.1:7891).
	for _, tc := range []struct {
		host, origin string
	}{
		{"panel.example.org", "https://panel.example.org"},
		{"panel.example.org:443", "https://panel.example.org"},
		{"127.0.0.1:7891", "https://panel.example.org:8888"},
	} {
		req := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"origin-guard-pass-123"}`))
		req.Host = tc.host
		req.Header.Set("X-Navie", "1")
		req.Header.Set("Origin", tc.origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("expected 200 for valid same-origin (%s / %s), got %d %s", tc.host, tc.origin, w.Code, w.Body.String())
		}
	}

	// Direct HTTP IP mode (local=false, r.TLS=nil): https:// Origin rejected and valid http:// Origin never sets Secure=true.
	local = false
	t.Setenv("NAVIE_HOST", "10.2.3.4")
	badHTTPSOrigin := httptest.NewRequest("POST", "http://10.2.3.4:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"origin-guard-pass-123"}`))
	badHTTPSOrigin.Host = "10.2.3.4:7891"
	badHTTPSOrigin.Header.Set("X-Navie", "1")
	badHTTPSOrigin.Header.Set("Origin", "https://10.2.3.4:7891")
	wBadScheme := httptest.NewRecorder()
	h.ServeHTTP(wBadScheme, badHTTPSOrigin)
	if wBadScheme.Code != 403 {
		t.Fatalf("expected 403 for https Origin on plain HTTP IP listener, got %d", wBadScheme.Code)
	}

	okHTTPOrigin := httptest.NewRequest("POST", "http://10.2.3.4:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"origin-guard-pass-123"}`))
	okHTTPOrigin.Host = "10.2.3.4:7891"
	okHTTPOrigin.Header.Set("X-Navie", "1")
	okHTTPOrigin.Header.Set("Origin", "http://10.2.3.4:7891")
	wOKHTTP := httptest.NewRecorder()
	h.ServeHTTP(wOKHTTP, okHTTPOrigin)
	if wOKHTTP.Code != 200 || len(wOKHTTP.Result().Cookies()) != 1 || wOKHTTP.Result().Cookies()[0].Secure {
		t.Fatalf("plain HTTP IP login failed or wrongly set Secure cookie: %d %+v", wOKHTTP.Code, wOKHTTP.Result().Cookies())
	}
}

func TestLocalhostSubdomainAndProxyHostUpstreamLoopbackBlocked(t *testing.T) {
	if domain("localhost") || domain("a.localhost") || domain("sub.panel.LOCALHOST") {
		t.Fatal("*.localhost must be rejected as a public proxy domain")
	}
	t.Setenv("NAVIE_PROXY_HOST", "panel.example.org:8888")
	for _, blocked := range []string{
		"http://a.localhost:7891",
		"http://sub.a.localhost:443",
		"http://[::ffff:127.0.0.1]:7891",
		"http://panel.example.org:7891",
		"https://panel.example.org:443",
	} {
		if err := validateUpstreamForDomains(blocked, []string{"node1.example.org"}, 443); err == nil {
			t.Fatalf("expected upstream %q blocked by loopback/panel guard", blocked)
		}
	}
	for _, badOrigin := range []string{
		"https://a.localhost:8443",
		"https://bad_host_name:8443",
		"https://singlelabel:8443",
	} {
		if got, err := validateExternalOrigin(badOrigin); err == nil {
			t.Fatalf("expected external origin %q rejected, got %q", badOrigin, got)
		}
	}
}

func TestBundleUploadNonBlockingAndRollbackExpirySync(t *testing.T) {
	fixture(t)
	local = true
	origService, origRunning, origHealth, origVerify, origFree, origUDP := service, running, health, verify, portFree, udpPortFree
	defer func() {
		service, running, health, verify, portFree, udpPortFree = origService, origRunning, origHealth, origVerify, origFree, origUDP
	}()
	if err := resetAdminCLI("admin", []byte("bundle-nonblock-123")); err != nil {
		t.Fatal(err)
	}
	h := routes()
	lw := httptest.NewRecorder()
	lreq := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"bundle-nonblock-123"}`))
	lreq.Header.Set("X-Navie", "1")
	h.ServeHTTP(lw, lreq)
	cookie := lw.Result().Cookies()[0]

	// 1) Holding global `lock` must NOT block /api/bundle?type=html with 409!
	lock.Lock()
	breq := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/bundle?type=html", strings.NewReader("<!doctype html><h1>Fast Upload</h1>"))
	breq.Header.Set("X-Navie", "1")
	breq.AddCookie(cookie)
	bw := httptest.NewRecorder()
	h.ServeHTTP(bw, breq)
	lock.Unlock()
	if bw.Code != 200 {
		t.Fatalf("expected /api/bundle to succeed without contending on global lock, got %d %s", bw.Code, bw.Body.String())
	}

	// 2) Failed apply() rollback MUST strip accounts that expired while apply was running!
	_ = os.Mkdir("core", 0750)
	_ = atomic("core/caddy", []byte("bin"), 0750)
	oldCfg, _ := current()
	oldCfg.Domain = "rollback.example.org"
	oldCfg.Accounts = []Account{
		{ID: "exp1", Name: "expiring_user", Password: "expiring-password-123", Enabled: true},
		{ID: "act1", Name: "active_user", Password: "active-password-1234", Enabled: true},
	}
	siteID, err := publish(oldCfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = atomic(conf, render(oldCfg, siteID), 0640)
	// Mark expiring_user as expired in committed DB config right before a failing apply runs.
	oldCfg.Accounts[0].Expires = time.Now().Add(-time.Minute).Format(time.RFC3339)
	rawOld, _ := json.Marshal(oldCfg)
	if err := commitConfig(rawOld, nil); err != nil {
		t.Fatal(err)
	}

	running = func() bool { return true }
	portFree = func(int) bool { return true }
	udpPortFree = func(int) bool { return true }
	service = func(string) error { return nil }
	verify = func(Config) error { return nil }
	health = func(Config) error { return errors.New("upstream probe 502") }

	nextCfg := oldCfg
	nextCfg.Title = "Failing Change"
	if _, err := apply(nextCfg); err == nil {
		t.Fatal("expected apply to fail and roll back")
	}
	rolledBack, _ := os.ReadFile(conf)
	if strings.Contains(string(rolledBack), "expiring_user") || !strings.Contains(string(rolledBack), "active_user") {
		t.Fatalf("rollback revived expired account or lost active account:\n%s", string(rolledBack))
	}

	// 3) Verify download() rejects plaintext HTTP URLs and sanitizeOutput masks SAVED_* lines.
	if _, err := download("http://example.com/file", 1024); err == nil {
		t.Fatal("download must reject non-HTTPS URLs")
	}
	masked := sanitizeOutput("SAVED_CF_Token='secret-token-value'\nDone", nil)
	if strings.Contains(masked, "secret-token-value") {
		t.Fatalf("sanitizeOutput leaked SAVED_CF_Token: %s", masked)
	}
}

func TestTLSProtocolVersionSelectionRenderValidateProbeAndBackup(t *testing.T) {
	fixture(t)

	primaryID := strings.Repeat("a", 48)
	extraID := strings.Repeat("b", 48)
	base := Config{
		Domain: "tls.example.com",
		Port:   443,
		QUIC:   true,
		Cert:   "auto",
		Mode:   "template",
		Site:   "studio",
		Title:  "TLS Test",
		ExtraDomains: []DomainSite{
			{Domain: "sub.example.com", Mode: "template", Site: "journal", Title: "Sub"},
		},
		Accounts: []Account{{ID: "u1", Name: "alice", Password: "alice-password-1234", Enabled: true}},
	}

	// 1) Default ("", "tls1.2") renders byte-for-byte without extra tls block on auto cert.
	defAuto := string(renderWithSites(base, primaryID, map[string]string{"sub.example.com": extraID}))
	if strings.Contains(defAuto, "protocols tls1.3") || strings.Contains(defAuto, "\n tls ") || strings.Contains(defAuto, "\n tls {") {
		t.Fatalf("default auto cert Caddyfile must not emit custom tls block:\n%s", defAuto)
	}
	base12 := base
	base12.TLSMin = "TLS1.2"
	if string(renderWithSites(base12, primaryID, map[string]string{"sub.example.com": extraID})) != defAuto {
		t.Fatal("TLSMin=tls1.2 should normalize to default Caddyfile output")
	}

	// 2) Strict TLS 1.3 with auto cert emits `tls { protocols tls1.3 tls1.3 }` and preserves extractSiteIDs.
	strictAuto := base
	strictAuto.TLSMin = "tls1.3"
	if err := validate(strictAuto); err != nil {
		t.Fatalf("valid TLSMin=tls1.3 rejected: %v", err)
	}
	auto13 := renderWithSites(strictAuto, primaryID, map[string]string{"sub.example.com": extraID})
	if !strings.Contains(string(auto13), " tls {\n  protocols tls1.3 tls1.3\n }\n route {") {
		t.Fatalf("missing strict TLS 1.3 block for auto cert:\n%s", string(auto13))
	}
	gotPrimary, gotExtras := extractSiteIDs(auto13)
	if gotPrimary != primaryID || gotExtras["sub.example.com"] != extraID {
		t.Fatalf("extractSiteIDs broken by tls block: primary=%q extras=%+v", gotPrimary, gotExtras)
	}

	// 3) Strict TLS 1.3 with file cert emits `tls <chain> <key> { protocols tls1.3 tls1.3 }`.
	strictFile := strictAuto
	strictFile.Port = 8443
	strictFile.Cert = "file"
	strictFile.Chain = "/etc/navie/certs/fullchain.pem"
	strictFile.Key = "/etc/navie/certs/key.pem"
	file13 := string(renderWithSites(strictFile, primaryID, map[string]string{"sub.example.com": extraID}))
	wantFileTLS := " tls /etc/navie/certs/fullchain.pem /etc/navie/certs/key.pem {\n  protocols tls1.3 tls1.3\n }\n route {"
	if !strings.Contains(file13, wantFileTLS) {
		t.Fatalf("missing strict TLS 1.3 block for file cert:\n%s", file13)
	}

	// 4) Reject invalid / deprecated / injected TLSMin values across validate and validateDraftFields.
	for _, bad := range []string{"tls1.0", "tls1.1", "ssl3.0", "tls1.3\n }\n respond /pwn 200 {"} {
		cBad := base
		cBad.TLSMin = bad
		if err := validate(cBad); err == nil {
			t.Fatalf("expected validate to reject TLSMin=%q", bad)
		}
		if err := validateDraftFields(cBad); err == nil {
			t.Fatalf("expected validateDraftFields to reject TLSMin=%q", bad)
		}
	}

	// 5) Backup & restore preserves TLSMin="tls1.3" AND accepts pre-1.14.0 backups without TLSMin.
	raw13, _ := json.Marshal(strictAuto)
	if err := commitConfig(raw13, nil); err != nil {
		t.Fatal(err)
	}
	bk, err := exportBackup()
	if err != nil {
		t.Fatal(err)
	}
	if bk.Config.TLSMin != "tls1.3" {
		t.Fatalf("expected backup TLSMin=tls1.3, got %q", bk.Config.TLSMin)
	}
	bkBytes, _ := json.Marshal(bk)
	// Clear config to simulate fresh host without core binary (restores to draft).
	if _, err := restoreBackup(bytes.NewReader(bkBytes)); err != nil {
		t.Fatalf("restoreBackup failed for TLSMin=tls1.3 backup: %v", err)
	}
	draft, err := loadDraft()
	if err != nil || draft == nil || draft.Config.TLSMin != "tls1.3" {
		t.Fatalf("restored draft lost TLSMin=tls1.3: %+v err=%v", draft, err)
	}

	// 6) Active TLS handshake verification: probeTLSConfigForHost rejects TLS 1.2-only server when TLSMin="tls1.3".
	chainPath, keyPath := writeSelfSignedSAN(t, t.TempDir(), []string{"tls.example.com"})
	pairCert, err := tls.LoadX509KeyPair(chainPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	startTLSServer := func(maxVer uint16) (int, func()) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tlsLn := tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{pairCert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   maxVer,
		})
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(200)
		})}
		go srv.Serve(tlsLn)
		port := ln.Addr().(*net.TCPAddr).Port
		return port, func() { _ = srv.Close() }
	}

	p12, close12 := startTLSServer(tls.VersionTLS12)
	defer close12()
	probeCfg := Config{Domain: "tls.example.com", Port: p12, Cert: "file", Chain: chainPath, Key: keyPath, Mode: "template"}
	if err := probeSite(probeCfg); err != nil {
		t.Fatalf("default TLS 1.2+1.3 probe should accept TLS 1.2 server: %v", err)
	}
	probeCfg.TLSMin = "tls1.3"
	if err := probeSite(probeCfg); err == nil {
		t.Fatal("strict TLS 1.3 probe must reject a TLS 1.2-only server")
	}

	p13, close13 := startTLSServer(tls.VersionTLS13)
	defer close13()
	probeCfg.Port = p13
	if err := probeSite(probeCfg); err != nil {
		t.Fatalf("strict TLS 1.3 probe should succeed against TLS 1.3 server: %v", err)
	}
}

func TestV115OnDemandRenewLogRetentionCleanupAccessAndSysStats(t *testing.T) {
	fixture(t)
	origMaint := maintExec
	defer func() { maintExec = origMaint }()

	var maintCalls []string
	maintExec = func(_ time.Duration, args ...string) (string, error) {
		maintCalls = append(maintCalls, strings.Join(args, " "))
		if len(args) > 0 && args[0] == "sys-scan" {
			return `{"aptBytes":1024,"tmpBytes":2048,"rotatedLogBytes":512,"journalArchiveBytes":4096}`, nil
		}
		if len(args) > 0 && args[0] == "sys-clean" {
			return `{"freedBytes":7680}`, nil
		}
		return "", nil
	}

	// 1) On-demand DNS renewal timer: disabled when no DNS cert exists, enabled when DNS cert is active,
	// and disabled again immediately when switching back to 443 auto cert.
	if hasManagedDNSCerts() {
		t.Fatal("fresh installation without DNS certs must report hasManagedDNSCerts() == false")
	}
	syncRenewTimer()
	if len(maintCalls) == 0 || maintCalls[len(maintCalls)-1] != "renew-disable" {
		t.Fatalf("expected renew-disable when no DNS cert exists, got %v", maintCalls)
	}

	dnsDir := filepath.Join("certs", "dns-tls.example.com")
	if err := os.MkdirAll(dnsDir, 0750); err != nil {
		t.Fatal(err)
	}
	chainPath, keyPath := writeSelfSignedSAN(t, dnsDir, []string{"tls.example.com"})
	dnsCfg := Config{
		Domain:   "tls.example.com",
		Port:     8443,
		Cert:     "file",
		Chain:    "/var/lib/navie/certs/dns-tls.example.com/fullchain.pem",
		Key:      "/var/lib/navie/certs/dns-tls.example.com/key.pem",
		Mode:     "template",
		Site:     "studio",
		Title:    "DNS Managed",
		Accounts: []Account{},
	}
	_ = chainPath
	_ = keyPath
	rawDNS, _ := json.Marshal(dnsCfg)
	if err := commitConfig(rawDNS, nil); err != nil {
		t.Fatal(err)
	}
	if !hasManagedDNSCerts() {
		t.Fatal("expected hasManagedDNSCerts() == true when active config uses certs/dns-*")
	}
	syncRenewTimer()
	if maintCalls[len(maintCalls)-1] != "renew-enable" {
		t.Fatalf("expected renew-enable when DNS cert is active, got %v", maintCalls)
	}

	autoCfg := dnsCfg
	autoCfg.Port = 443
	autoCfg.Cert = "auto"
	autoCfg.Chain = ""
	autoCfg.Key = ""
	rawAuto, _ := json.Marshal(autoCfg)
	if err := commitConfig(rawAuto, nil); err != nil {
		t.Fatal(err)
	}
	if hasManagedDNSCerts() {
		t.Fatal("switching back to 443 auto cert must report hasManagedDNSCerts() == false")
	}
	syncRenewTimer()
	if maintCalls[len(maintCalls)-1] != "renew-disable" {
		t.Fatalf("expected renew-disable after switching to auto cert, got %v", maintCalls)
	}

	// 2) Log retention pruning (audit logs + renewal.log blocks) and manual log clearing.
	now := time.Now()
	oldAudit := AuditEntry{Time: now.AddDate(0, 0, -45).Format("2006-01-02 15:04:05"), IP: "127.0.0.1", Action: "login", OK: true, Detail: "old"}
	freshAudit := AuditEntry{Time: now.Add(-2 * time.Hour).Format("2006-01-02 15:04:05"), IP: "127.0.0.1", Action: "login", OK: true, Detail: "fresh"}
	auditRaw, _ := json.Marshal([]AuditEntry{freshAudit, oldAudit})
	_ = set("audit", string(auditRaw))

	oldISO := now.AddDate(0, 0, -20).UTC().Format(time.RFC3339)
	newISO := now.Add(-1 * time.Hour).UTC().Format(time.RFC3339)
	renewSample := fmt.Sprintf("%s DNS 续期检查退出码 0\nold line\n%s DNS 续期检查退出码 0\nfresh line\n", oldISO, newISO)
	if err := os.WriteFile("renewal.log", []byte(renewSample), 0640); err != nil {
		t.Fatal(err)
	}
	if err := setLogRetentionDays(7); err != nil {
		t.Fatal(err)
	}
	if got := getAuditLogs(); len(got) != 1 || got[0].Detail != "fresh" {
		t.Fatalf("expected old audit entry pruned under 7-day retention, got %+v", got)
	}
	gotRenew := renewalLog()
	if strings.Contains(gotRenew, "old line") || !strings.Contains(gotRenew, "fresh line") {
		t.Fatalf("expected old renewal.log block pruned, got:\n%s", gotRenew)
	}
	if err := clearPanelLogs("all"); err != nil {
		t.Fatal(err)
	}
	if len(getAuditLogs()) != 0 || renewalLog() != "" {
		t.Fatal("clearPanelLogs(all) failed to clear audit and renewal logs")
	}

	// 3) System garbage & panel cache scan + cleanup protects live sites/certs while removing orphans.
	liveSite := strings.Repeat("a", 48)
	orphanSite := strings.Repeat("f", 48)
	for _, id := range []string{liveSite, orphanSite} {
		_ = os.MkdirAll(filepath.Join("public", id), 0750)
		_ = os.WriteFile(filepath.Join("public", id, "index.html"), []byte(strings.Repeat("x", 512)), 0640)
	}
	_ = os.MkdirAll("core", 0750)
	_ = os.WriteFile(conf, render(autoCfg, liveSite), 0640)
	_ = os.MkdirAll("build-orphan123", 0700)
	_ = os.WriteFile(filepath.Join("build-orphan123", "tmp.bin"), []byte(strings.Repeat("y", 1024)), 0600)

	scan := scanCleanup()
	if scan.PublicOrphanBytes < 512 || scan.CertOrphanBytes == 0 || scan.BuildCacheBytes < 1024 || scan.SystemTrashBytes != 7680 {
		t.Fatalf("unexpected cleanup scan result: %+v", scan)
	}
	cleanRes, err := runCleanup(true, true)
	if err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join("public", liveSite, "index.html")) {
		t.Fatal("cleanup must preserve live site directory")
	}
	if exists(filepath.Join("public", orphanSite)) || exists("build-orphan123") || exists(dnsDir) {
		t.Fatal("cleanup failed to remove orphan public, build-*, or retired dns-* directory")
	}
	if cleanRes["systemFreedBytes"].(int64) != 7680 {
		t.Fatalf("unexpected systemFreedBytes: %+v", cleanRes)
	}

	// 4) 3x-ui style web panel listen IP/port validation & HTTPS reverse-proxy Origin check.
	openAcc, err := buildWebPanelAccess(WebAccessInput{ListenIP: "0.0.0.0", ListenPort: 2053}, 443)
	if err != nil || openAcc.addr != "0.0.0.0:2053" || !openAcc.allowHTTP {
		t.Fatalf("expected 3x-ui open 0.0.0.0:2053 HTTP access valid, got %+v err=%v", openAcc, err)
	}
	if _, err := buildWebPanelAccess(WebAccessInput{ListenIP: "0.0.0.0", ListenPort: 443}, 443); err == nil {
		t.Fatal("panel port colliding with core port or <1024 must be rejected")
	}
	if _, err := buildWebPanelAccess(WebAccessInput{ListenIP: "0.0.0.0", ListenPort: 8443}, 8443); err == nil {
		t.Fatal("panel port colliding with core port 8443 must be rejected")
	}

	origLocal := local
	local = false
	defer func() { local = origLocal }()
	t.Setenv("NAVIE_TRUST_PROXY", "1")
	rpReq := httptest.NewRequest("POST", "http://panel.example.com/api/state", nil)
	rpReq.Host = "panel.example.com"
	rpReq.Header.Set("Origin", "https://panel.example.com")
	rpReq.Header.Set("Sec-Fetch-Site", "same-origin")
	if !sameOriginAPIRequest(rpReq) || !requestIsHTTPS(rpReq) {
		t.Fatal("trusted HTTPS reverse proxy forwarding to 0.0.0.0 HTTP listener must pass sameOriginAPIRequest and set Secure cookie")
	}

	// 5) System status telemetry snapshot includes real CPU core count and runtime memory.
	sys := currentSysStats()
	if sys.CPUCores < 1 || sys.PanelMem == 0 || sys.GoVersion == "" {
		t.Fatalf("unexpected SysStats snapshot: %+v", sys)
	}
}
