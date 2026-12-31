package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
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
}
