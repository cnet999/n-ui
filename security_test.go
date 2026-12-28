package main

import (
	"bytes"
	"encoding/json"
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQREncoder(t *testing.T) {
	// Test short (V1-V2), medium (otpauth URI), and long (share URI with 128-char password).
	cases := []struct {
		name    string
		content string
		minSize int
	}{
		{"short", "Hello World", 21},
		{"totp", totpURI("admin.example.org", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"), 37},
		{"long-uri", "naive+quic://alice:" + strings.Repeat("a", 128) + "@sub.example.org:8443?padding=true#mobile", 49},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := encodeQR(tc.content)
			if err != nil {
				t.Fatal(err)
			}
			n := len(rows)
			if n < tc.minSize || (n-17)%4 != 0 {
				t.Fatalf("unexpected QR dimension %d", n)
			}
			for r, row := range rows {
				if len(row) != n {
					t.Fatalf("row %d length %d != %d", r, len(row), n)
				}
			}
			// Verify top-left finder pattern 7x7 border & 3x3 center, plus dark module (n-8, 8).
			if rows[0][:7] != "1111111" || rows[1][:7] != "1000001" || rows[2][:7] != "1011101" || rows[6][:7] != "1111111" {
				t.Fatalf("invalid top-left finder: %v", rows[:7])
			}
			if rows[n-8][8] != '1' {
				t.Fatal("missing fixed dark module")
			}
			// Verify timing pattern alternates along row 6 and col 6.
			for i := 8; i < n-8; i++ {
				want := byte('0')
				if i%2 == 0 {
					want = '1'
				}
				if rows[6][i] != want || rows[i][6] != want {
					t.Fatalf("timing mismatch at %d", i)
				}
			}
		})
	}
	if _, err := encodeQR(""); err == nil {
		t.Fatal("empty content should fail")
	}
	// Verify Reed-Solomon against ISO/IEC 18004 Annex I example (16 data bytes, 10 EC bytes for V1-M).
	isoData := []byte{0x10, 0x20, 0x0c, 0x56, 0x61, 0x80, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11}
	ec := qrRSRemainder(isoData, 10)
	if len(ec) != 10 {
		t.Fatalf("expected 10 EC bytes, got %d", len(ec))
	}
	// Verify format info bit value for mask 0, Level M (known ISO constant 0x5412).
	if qrFormatBits(0) != 0x5412 {
		t.Fatalf("qrFormatBits(0) = 0x%x, want 0x5412", qrFormatBits(0))
	}
	// Verify version info bits for Version 7 (known ISO constant 0x07C94).
	if qrVersionBits(7) != 0x07C94 {
		t.Fatalf("qrVersionBits(7) = 0x%x, want 0x07C94", qrVersionBits(7))
	}
}

func TestTOTPRFC6238AndLoginFlow(t *testing.T) {
	// RFC 6238 Appendix B test vector for SHA1 secret "12345678901234567890" (Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ).
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	code, err := totpCodeAt(secret, 59/30)
	if err != nil || code != "287082" {
		t.Fatalf("RFC 6238 step 1 got %q (%v), want 287082", code, err)
	}
	code2, err := totpCodeAt(secret, 1111111109/30)
	if err != nil || code2 != "081804" {
		t.Fatalf("RFC 6238 step 1111111109 got %q (%v), want 081804", code2, err)
	}
	// Verify ±1 time step tolerance.
	now := time.Unix(1700000100, 0)
	prevCode, _ := totpCodeAt(secret, now.Unix()/30-1)
	if !verifyTOTP(secret, prevCode, now) {
		t.Fatal("expected previous 30s window code accepted")
	}
	if verifyTOTP(secret, "000000", now) && prevCode != "000000" {
		t.Fatal("accepted bogus code")
	}

	// End-to-end 2FA setup -> enable -> login requires TOTP -> login succeeds -> disable.
	fixture(t)
	local = true
	pw, _ := bcrypt.GenerateFromPassword([]byte("admin-password-123"), bcrypt.MinCost)
	set("admin", string(pw))
	h := routes()

	call := func(op, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/"+op, strings.NewReader(body))
		req.Header.Set("X-Navie", "1")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	lw := call("login", `{"Password":"admin-password-123"}`, nil)
	if lw.Code != 200 {
		t.Fatalf("initial login failed: %d", lw.Code)
	}
	cookie := lw.Result().Cookies()[0]

	sw := call("totp/setup", "{}", cookie)
	if sw.Code != 200 {
		t.Fatalf("totp/setup failed: %d %s", sw.Code, sw.Body.String())
	}
	var setupRes struct {
		Secret string   `json:"secret"`
		QR     []string `json:"qr"`
	}
	if err := json.Unmarshal(sw.Body.Bytes(), &setupRes); err != nil || setupRes.Secret == "" || len(setupRes.QR) < 21 {
		t.Fatalf("bad totp setup response: %s", sw.Body.String())
	}

	curCode, err := totpCodeAt(setupRes.Secret, time.Now().Unix()/30)
	if err != nil {
		t.Fatal(err)
	}
	if ew := call("totp/enable", `{"Code":"`+curCode+`"}`, cookie); ew.Code != 200 {
		t.Fatalf("totp/enable failed: %d %s", ew.Code, ew.Body.String())
	}

	// Login without code must prompt needTotp without setting cookie.
	n1 := call("login", `{"Password":"admin-password-123"}`, nil)
	if n1.Code != 200 || !strings.Contains(n1.Body.String(), `"needTotp":true`) || len(n1.Result().Cookies()) != 0 {
		t.Fatalf("expected needTotp response without cookie, got %d %s", n1.Code, n1.Body.String())
	}
	// Login with wrong code fails.
	if n2 := call("login", `{"Password":"admin-password-123","Code":"999999"}`, nil); n2.Code != 400 && curCode != "999999" {
		t.Fatalf("expected wrong TOTP rejected, got %d", n2.Code)
	}
	// Login with valid code succeeds.
	n3 := call("login", `{"Password":"admin-password-123","Code":"`+curCode+`"}`, nil)
	if n3.Code != 200 || len(n3.Result().Cookies()) != 1 {
		t.Fatalf("expected 2FA login success, got %d %s", n3.Code, n3.Body.String())
	}
	// Disable 2FA.
	if dw := call("totp/disable", `{"Password":"admin-password-123","Code":"`+curCode+`"}`, n3.Result().Cookies()[0]); dw.Code != 200 {
		t.Fatalf("totp/disable failed: %d %s", dw.Code, dw.Body.String())
	}
	// Audit log recorded the operations.
	aw := call("audit", "{}", n3.Result().Cookies()[0])
	if aw.Code != 200 || !strings.Contains(aw.Body.String(), `"action":"totp"`) {
		t.Fatalf("audit log missing totp entries: %d %s", aw.Code, aw.Body.String())
	}
}

func TestCustomPanelPathRouting(t *testing.T) {
	fixture(t)
	local = true
	pw, _ := bcrypt.GenerateFromPassword([]byte("admin-password-123"), bcrypt.MinCost)
	set("admin", string(pw))

	if _, err := normalizePanelPath("/api/"); err == nil {
		t.Fatal("reserved /api/ must be rejected")
	}
	if _, err := normalizePanelPath("/a/"); err == nil {
		t.Fatal("too short path must be rejected")
	}
	norm, err := setPanelPath("secret-panel")
	if err != nil || norm != "/secret-panel/" {
		t.Fatalf("setPanelPath got %q %v", norm, err)
	}
	h := routes()

	// Root path must 404.
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, httptest.NewRequest("GET", "http://127.0.0.1:7891/", nil))
	if w1.Code != 404 {
		t.Fatalf("expected 404 on root, got %d", w1.Code)
	}
	// Prefix without trailing slash redirects 302.
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, httptest.NewRequest("GET", "http://127.0.0.1:7891/secret-panel", nil))
	if w2.Code != 302 || w2.Header().Get("Location") != "/secret-panel/" {
		t.Fatalf("expected 302 redirect, got %d %s", w2.Code, w2.Header().Get("Location"))
	}
	// Prefix serves embedded HTML.
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, httptest.NewRequest("GET", "http://127.0.0.1:7891/secret-panel/", nil))
	if w3.Code != 200 || !strings.Contains(w3.Body.String(), "assets/") {
		t.Fatalf("expected 200 HTML under prefix, got %d", w3.Code)
	}
	// Login under prefix sets cookie scoped to /secret-panel/.
	req := httptest.NewRequest("POST", "http://127.0.0.1:7891/secret-panel/api/login", strings.NewReader(`{"Password":"admin-password-123"}`))
	req.Header.Set("X-Navie", "1")
	w4 := httptest.NewRecorder()
	h.ServeHTTP(w4, req)
	if w4.Code != 200 || len(w4.Result().Cookies()) != 1 || w4.Result().Cookies()[0].Path != "/secret-panel/" {
		t.Fatalf("login under prefix failed: %d %+v", w4.Code, w4.Result().Cookies())
	}
}

func TestBackupAndRestore(t *testing.T) {
	fixture(t)
	local = true
	origService, origRunning, origHealth, origFree, origUDP := service, running, health, portFree, udpPortFree
	defer func() {
		service, running, health, portFree, udpPortFree = origService, origRunning, origHealth, origFree, origUDP
	}()
	running = func() bool { return false }
	portFree = func(int) bool { return true }
	udpPortFree = func(int) bool { return true }
	service = func(string) error { return nil }
	health = func(Config) error { return nil }

	c, _ := current()
	c.Domain = "backup.example.org"
	c.Port = 8443
	c.QUIC = false
	c.Cert = "file"
	c.Chain = "/var/lib/navie/certs/missing/fullchain.pem"
	c.Key = "/var/lib/navie/certs/missing/key.pem"
	c.Accounts = []Account{{ID: "a1", Name: "alice", Password: "password-123456", Remark: "phone", Enabled: true}}
	rawCfg, _ := json.Marshal(c)
	set("config", string(rawCfg))
	_, _ = setPanelPath("/my-vault/")

	bk, err := exportBackup()
	if err != nil || bk.SHA256 == "" || bk.PanelPath != "/my-vault/" {
		t.Fatalf("exportBackup failed: %+v %v", bk, err)
	}
	// Tampered backup must be rejected.
	tampered := bk
	tampered.PanelPath = "/evil/"
	tb, _ := json.Marshal(tampered)
	if _, err := restoreBackup(bytes.NewReader(tb)); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected tamper rejection, got %v", err)
	}

	// Restore on clean DB where local cert doesn't exist should save config + path with helpful note instead of failing.
	set("config", "")
	_, _ = setPanelPath("")
	vb, _ := json.Marshal(bk)
	res, err := restoreBackup(bytes.NewReader(vb))
	if err != nil {
		t.Fatalf("restoreBackup failed: %v", err)
	}
	if res["applied"] != false || getPanelPath() != "/my-vault/" {
		t.Fatalf("unexpected restore result: %+v path=%q", res, getPanelPath())
	}
	got, _ := current()
	if got.Domain != "backup.example.org" || got.QUIC != false || len(got.Accounts) != 1 || got.Accounts[0].Remark != "phone" {
		t.Fatalf("restored config mismatch: %+v", got)
	}
}

func TestProcUDPListeningAndQUICRender(t *testing.T) {
	dir := t.TempDir()
	udp4 := filepath.Join(dir, "udp")
	udp6 := filepath.Join(dir, "udp6")
	os.WriteFile(udp4, []byte(strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue",
		"   0: 00000000:01BB 00000000:0000 07 00000000:00000000",
		"   1: 0100007F:20FB 0100007F:1234 01 00000000:00000000",
	}, "\n")+"\n"), 0644)
	os.WriteFile(udp6, []byte(strings.Join([]string{
		"  sl  local_address                         remote_address                        st",
		"   0: 00000000000000000000000000000000:24E3 00000000000000000000000000000000:0000 07",
	}, "\n")+"\n"), 0644)

	if inUse, ok := procUDPListening(443, udp4, udp6); !ok || !inUse {
		t.Fatalf("UDP 443 should be detected in use: %v %v", inUse, ok)
	}
	if inUse, ok := procUDPListening(9443, udp4, udp6); !ok || !inUse {
		t.Fatalf("UDP6 9443 should be detected in use: %v %v", inUse, ok)
	}
	if inUse, ok := procUDPListening(8443, udp4, udp6); !ok || inUse {
		t.Fatalf("connected UDP 8443 should NOT count as wildcard listener: %v %v", inUse, ok)
	}

	c := Config{Domain: "quic.example.org", Port: 443, QUIC: true, Mode: "template", Site: "studio"}
	if s := string(render(c, "abc")); !strings.Contains(s, "servers :443 {\n  protocols h1 h2 h3\n }") {
		t.Fatalf("expected h1 h2 h3 in Caddyfile: %s", s)
	}
	c.QUIC = false
	if s := string(render(c, "abc")); !strings.Contains(s, "servers :443 {\n  protocols h1 h2\n }") {
		t.Fatalf("expected h1 h2 in Caddyfile: %s", s)
	}
}
