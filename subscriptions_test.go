package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestAccountSubscriptions(t *testing.T) {
	fixture(t)
	cfg, _ := current()
	cfg.Domain = "proxy.example.org"
	cfg.Accounts = []Account{{ID: "first", Name: "alice", Password: "first-password", Enabled: true, Remark: "手机: 工作"}, {ID: "second", Name: "bob", Password: "second-password", Enabled: true}}
	persist := func() {
		t.Helper()
		data, _ := json.Marshal(cfg)
		if err := commitConfig(data, nil); err != nil {
			t.Fatal(err)
		}
	}
	persist()
	link := func(id string, rotate bool) string {
		t.Helper()
		p, err := subscriptionPath(id, rotate)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	fetch := func(p string, want int) string {
		t.Helper()
		req := httptest.NewRequest("GET", "https://localhost"+p, nil)
		w := httptest.NewRecorder()
		routes().ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("status %d want %d", w.Code, want)
		}
		return w.Body.String()
	}
	a, b := link("first", false), link("second", false)
	if a != link("first", false) || a == b {
		t.Fatal("unexpected subscription identity")
	}
	_, err := setPanelPath("/new-panel/")
	if err != nil {
		t.Fatal(err)
	}
	body := fetch(a, 200)
	if !strings.Contains(body, "first-password") || strings.Contains(body, "second-password") || !strings.Contains(body, "protocol: quic") {
		t.Fatal("incorrect account or protocols")
	}
	if dst := os.Getenv("NAVIE_TEST_PROFILE"); dst != "" {
		if err := os.WriteFile(dst, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	a2 := link("first", true)
	fetch(a, 404)
	fetch(b, 200)
	cfg.QUIC = false
	cfg.Accounts[0].Enabled = false
	persist()
	fetch(a2, 404)
	cfg.Accounts[0].Enabled = true
	cfg.Accounts[0].Expires = "2000-01-01T00:00:00Z"
	persist()
	fetch(a2, 404)
	cfg.Accounts[0].Expires = ""
	persist()
	if strings.Contains(fetch(a2, 200), "protocol: quic") {
		t.Fatal("unexpected QUIC")
	}
	deleted := cfg.Accounts[0]
	cfg.Accounts = cfg.Accounts[1:]
	persist()
	fetch(a2, 404)
	cfg.Accounts = append(cfg.Accounts, deleted)
	persist()
	fetch(a2, 404)
	fetch(b, 200)
}

func TestEditorRevisionIncludesDraft(t *testing.T) {
	fixture(t)
	c, _ := current()
	c.Domain = "live.example.org"
	c.Accounts = []Account{{ID: "first", Name: "alice", Password: "live-password", Enabled: true}}
	raw, _ := json.Marshal(c)
	if err := commitConfig(raw, nil); err != nil {
		t.Fatal(err)
	}
	oldRev, _ := revision()
	c.Mode = "zip"
	c.Bundle = strings.Repeat("a", 48)
	c.Accounts[0].Password = "draft-password"
	bk := BackupPayload{Format: "navie-backup", Config: c, PanelPath: "/backup/", SHA256: backupDigest(c, "/backup/")}
	raw, _ = json.Marshal(bk)
	if _, err := restoreBackup(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	if getPanelPath() != "" {
		t.Fatal("draft changed active path")
	}
	rev, _ := revision()
	if rev == oldRev {
		t.Fatal("draft did not invalidate editor")
	}
	c.Accounts[0].Password = ""
	raw, _ = json.Marshal(map[string]any{"Revision": oldRev, "Config": c})
	_, err := action("apply", "", httptest.NewRecorder(), httptest.NewRequest("POST", "/api/apply", bytes.NewReader(raw)))
	if !errors.Is(err, errEditConflict) {
		t.Fatal("stale editor accepted", err)
	}
	live, _ := current()
	d, _ := loadDraft()
	if live.Accounts[0].Password != "live-password" || d == nil || d.Config.Accounts[0].Password != "draft-password" {
		t.Fatal("unexpected config mutation")
	}
	if err := commitConfig([]byte(`{"Accounts":[]}`), d.PanelPath); err != nil {
		t.Fatal(err)
	}
	d, _ = loadDraft()
	if d != nil || getPanelPath() != "/backup/" {
		t.Fatal("path or draft commit failed")
	}
}

func TestSingboxSubscriptionsAndExport(t *testing.T) {
	fixture(t)
	local = true
	if err := resetAdminCLI("admin", []byte("singbox-test-password-1")); err != nil {
		t.Fatal(err)
	}
	cfg, _ := current()
	cfg.Domain = "proxy.example.org"
	cfg.Port = 8443
	cfg.QUIC = true
	cfg.Accounts = []Account{
		{ID: "sb1", Name: "alice", Password: "alice-password-1234", Enabled: true, Remark: "手机 · 节点"},
		{ID: "sb2", Name: "bob", Password: "bob-password-123456", Enabled: true},
	}
	persist := func() {
		t.Helper()
		raw, _ := json.Marshal(cfg)
		if err := commitConfig(raw, nil); err != nil {
			t.Fatal(err)
		}
	}
	persist()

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
	getSub := func(path string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest("GET", "https://panel.example.org:8888"+path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("GET %s: status %d want %d body=%s", path, w.Code, want, w.Body.String())
		}
		return w
	}

	lw := post("login", `{"Username":"admin","Password":"singbox-test-password-1"}`, nil)
	if lw.Code != 200 || len(lw.Result().Cookies()) != 1 {
		t.Fatalf("login failed: %d %s", lw.Code, lw.Body.String())
	}
	cookie := lw.Result().Cookies()[0]

	// 1) Offline sing-box export (no origin) returns complete 1.13+ JSON with needOrigin=true.
	wOff := post("export?name=alice&proto=https&format=singbox", "", cookie)
	if wOff.Code != 200 {
		t.Fatalf("offline singbox export failed: %d %s", wOff.Code, wOff.Body.String())
	}
	var offRes struct {
		Format     string          `json:"format"`
		Proto      string          `json:"proto"`
		TUN        bool            `json:"tun"`
		NeedOrigin bool            `json:"needOrigin"`
		Singbox    json.RawMessage `json:"singbox"`
	}
	if err := json.Unmarshal(wOff.Body.Bytes(), &offRes); err != nil {
		t.Fatal(err)
	}
	if offRes.Format != "singbox" || offRes.Proto != "https" || !offRes.TUN || !offRes.NeedOrigin {
		t.Fatalf("unexpected offline export metadata: %+v", offRes)
	}
	// Verify sing-box 1.13+ structure and absence of deprecated fields.
	rawSB := string(offRes.Singbox)
	for _, forbidden := range []string{`"type":"block"`, `"type":"dns"`, `"address":"local"`, `"insecure":`, `"interface_name"`} {
		if strings.Contains(rawSB, forbidden) {
			t.Fatalf("sing-box JSON contains deprecated/unsupported field %s: %s", forbidden, rawSB)
		}
	}
	var doc map[string]any
	if err := json.Unmarshal(offRes.Singbox, &doc); err != nil {
		t.Fatal(err)
	}
	inbounds := doc["inbounds"].([]any)
	if len(inbounds) != 2 || inbounds[0].(map[string]any)["type"] != "tun" || inbounds[1].(map[string]any)["type"] != "mixed" {
		t.Fatalf("expected tun + mixed inbounds, got %+v", inbounds)
	}
	outbounds := doc["outbounds"].([]any)
	if len(outbounds) != 4 {
		t.Fatalf("expected selector + https + quic + direct outbounds, got %d", len(outbounds))
	}
	sel := outbounds[0].(map[string]any)
	if sel["type"] != "selector" || sel["default"] != "手机 · 节点 · HTTPS" {
		t.Fatalf("unexpected selector outbound: %+v", sel)
	}
	httpsNode := outbounds[1].(map[string]any)
	if httpsNode["type"] != "naive" || httpsNode["server"] != "proxy.example.org" || httpsNode["server_port"].(float64) != 8443 || httpsNode["username"] != "alice" || httpsNode["password"] != "alice-password-1234" {
		t.Fatalf("unexpected HTTPS naive outbound: %+v", httpsNode)
	}
	quicNode := outbounds[2].(map[string]any)
	if quicNode["quic"] != true || quicNode["quic_congestion_control"] != "bbr" {
		t.Fatalf("unexpected QUIC naive outbound: %+v", quicNode)
	}

	// 2) Online sing-box export with valid external HTTPS origin generates official QR code + /s/<token>.json URL.
	origin := "https://panel.example.org:8888"
	wQR := post("export?name=alice&proto=quic&format=singbox&origin="+url.QueryEscape(origin), "", cookie)
	if wQR.Code != 200 {
		t.Fatalf("online singbox export failed: %d %s", wQR.Code, wQR.Body.String())
	}
	var qrRes struct {
		NeedOrigin bool     `json:"needOrigin"`
		URI        string   `json:"uri"`
		RemoteURL  string   `json:"remoteUrl"`
		QR         []string `json:"qr"`
	}
	if err := json.Unmarshal(wQR.Body.Bytes(), &qrRes); err != nil {
		t.Fatal(err)
	}
	if qrRes.NeedOrigin || !strings.HasPrefix(qrRes.URI, "sing-box://import-remote-profile?url=") || !strings.HasPrefix(qrRes.RemoteURL, origin+"/s/") || !strings.Contains(qrRes.RemoteURL, ".json?proto=quic") {
		t.Fatalf("unexpected sing-box QR payload: %+v", qrRes)
	}
	decoded, err := decodeQRForTest(qrRes.QR)
	if err != nil || decoded != qrRes.URI {
		t.Fatalf("sing-box QR failed decode verification: got %q (%v) want %q", decoded, err, qrRes.URI)
	}

	// 3) Fetching the remote URL returns valid sing-box JSON with QUIC selected as default; ?format=singbox & ?tun=0 also work.
	u, err := url.Parse(qrRes.RemoteURL)
	if err != nil {
		t.Fatal(err)
	}
	subResp := getSub(u.RequestURI(), 200)
	if !strings.Contains(subResp.Header().Get("Content-Type"), "application/json") || subResp.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("unexpected headers: %+v", subResp.Header())
	}
	var subDoc map[string]any
	if err := json.Unmarshal(subResp.Body.Bytes(), &subDoc); err != nil {
		t.Fatalf("remote sing-box profile invalid JSON: %v", err)
	}
	subSel := subDoc["outbounds"].([]any)[0].(map[string]any)
	if subSel["default"] != "手机 · 节点 · QUIC" {
		t.Fatalf("expected QUIC selected as default, got %+v", subSel)
	}
	if strings.Contains(subResp.Body.String(), "bob-password") {
		t.Fatal("leaked another account password into alice's sing-box subscription")
	}

	// ?format=singbox&tun=0 omits tun inbound and keeps mixed inbound only.
	baseTokenPath := strings.TrimSuffix(u.Path, ".json")
	noTunResp := getSub(baseTokenPath+"?format=singbox&tun=0", 200)
	var noTunDoc map[string]any
	if err := json.Unmarshal(noTunResp.Body.Bytes(), &noTunDoc); err != nil {
		t.Fatal(err)
	}
	noTunIn := noTunDoc["inbounds"].([]any)
	if len(noTunIn) != 1 || noTunIn[0].(map[string]any)["type"] != "mixed" {
		t.Fatalf("expected only mixed inbound when tun=0, got %+v", noTunIn)
	}

	// 4) Invalid origins & formats rejected cleanly with 400.
	for _, badOrigin := range []string{
		"http://panel.example.org:8888",
		"https://127.0.0.1:7891",
		"https://localhost:7891",
		"https://[::1]:7891",
		"https://panel.example.org/sub",
		"https://user:pass@panel.example.org",
	} {
		if w := post("export?name=alice&proto=https&format=singbox&origin="+url.QueryEscape(badOrigin), "", cookie); w.Code != 400 {
			t.Fatalf("expected 400 for bad origin %q, got %d %s", badOrigin, w.Code, w.Body.String())
		}
	}
	if w := post("export?name=alice&proto=https&format=unknown", "", cookie); w.Code != 400 {
		t.Fatalf("expected 400 for unknown format, got %d", w.Code)
	}

	// 5) Disabling QUIC falls back to HTTPS; disabling/expiring/rotating revokes /s/<token>.json immediately.
	cfg.QUIC = false
	persist()
	fbResp := getSub(u.RequestURI(), 200)
	var fbDoc map[string]any
	_ = json.Unmarshal(fbResp.Body.Bytes(), &fbDoc)
	if len(fbDoc["outbounds"].([]any)) != 3 {
		t.Fatalf("QUIC node should be omitted when QUIC disabled: %s", fbResp.Body.String())
	}

	cfg.Accounts[0].Enabled = false
	persist()
	getSub(u.Path, 404)

	cfg.Accounts[0].Enabled = true
	persist()
	getSub(u.Path, 200)

	// Rotating token revokes old .json URL while new .json URL works.
	newSubPath, err := subscriptionPath("sb1", true)
	if err != nil {
		t.Fatal(err)
	}
	getSub(u.Path, 404)
	getSub(newSubPath+".json", 200)
}
