package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Independent QR Code decoder for Byte-mode Level M (Versions 1-16) used to verify
// that every generated matrix actually decodes back to the exact original payload
// and has zero Reed-Solomon syndrome errors across all blocks.
func decodeQRForTest(rows []string) (string, error) {
	n := len(rows)
	if n < 21 || (n-17)%4 != 0 {
		return "", fmt.Errorf("invalid dimension %d", n)
	}
	ver := (n - 17) / 4
	if ver < 1 || ver > len(qrSpecsM) {
		return "", fmt.Errorf("unsupported version %d", ver)
	}
	spec := qrSpecsM[ver-1]
	grid := make([][]bool, n)
	for r := 0; r < n; r++ {
		if len(rows[r]) != n {
			return "", fmt.Errorf("ragged row %d", r)
		}
		grid[r] = make([]bool, n)
		for c := 0; c < n; c++ {
			grid[r][c] = rows[r][c] == '1'
		}
	}

	// Verify all 3 finder patterns.
	for _, org := range [][2]int{{0, 0}, {0, n - 7}, {n - 7, 0}} {
		for dr := 0; dr < 7; dr++ {
			for dc := 0; dc < 7; dc++ {
				want := dr == 0 || dr == 6 || dc == 0 || dc == 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)
				if grid[org[0]+dr][org[1]+dc] != want {
					return "", fmt.Errorf("finder mismatch at (%d,%d)", org[0]+dr, org[1]+dc)
				}
			}
		}
	}

	// Verify ALL required alignment patterns (including those on timing lines for V >= 7).
	for _, ar := range spec.align {
		for _, ac := range spec.align {
			if (ar <= 8 && ac <= 8) || (ar <= 8 && ac >= n-9) || (ar >= n-9 && ac <= 8) {
				continue
			}
			for dr := -2; dr <= 2; dr++ {
				for dc := -2; dc <= 2; dc++ {
					want := dr == -2 || dr == 2 || dc == -2 || dc == 2 || (dr == 0 && dc == 0)
					if grid[ar+dr][ac+dc] != want {
						return "", fmt.Errorf("alignment pattern mismatch at center (%d,%d) delta (%d,%d)", ar, ac, dr, dc)
					}
				}
			}
		}
	}

	// Verify both copies of format info and recover mask.
	c1 := [15][2]int{
		{0, 8}, {1, 8}, {2, 8}, {3, 8}, {4, 8}, {5, 8}, {7, 8}, {8, 8},
		{8, 7}, {8, 5}, {8, 4}, {8, 3}, {8, 2}, {8, 1}, {8, 0},
	}
	fmt1, fmt2 := 0, 0
	for i, p := range c1 {
		if grid[p[0]][p[1]] {
			fmt1 |= 1 << i
		}
	}
	for i := 0; i < 8; i++ {
		if grid[8][n-1-i] {
			fmt2 |= 1 << i
		}
	}
	for i := 8; i < 15; i++ {
		if grid[n-15+i][8] {
			fmt2 |= 1 << i
		}
	}
	if fmt1 != fmt2 {
		return "", fmt.Errorf("format copies differ: 0x%x vs 0x%x", fmt1, fmt2)
	}
	unmaskedFmt := fmt1 ^ 0x5412
	ecLevel := (unmaskedFmt >> 13) & 3
	mask := (unmaskedFmt >> 10) & 7
	if ecLevel != 0 {
		return "", fmt.Errorf("expected ECC M (0), got %d", ecLevel)
	}
	if qrFormatBits(mask) != fmt1 {
		return "", fmt.Errorf("format BCH check failed: 0x%x", fmt1)
	}

	// Verify version info for V >= 7.
	if ver >= 7 {
		wantV := qrVersionBits(ver)
		v1, v2 := 0, 0
		for i := 0; i < 18; i++ {
			a, b := n-11+i%3, i/3
			if grid[a][b] {
				v1 |= 1 << i
			}
			if grid[b][a] {
				v2 |= 1 << i
			}
		}
		if v1 != wantV || v2 != wantV {
			return "", fmt.Errorf("version info mismatch: v1=0x%x v2=0x%x want=0x%x", v1, v2, wantV)
		}
	}

	// Reconstruct function-module mask.
	fn := make([][]bool, n)
	tmp := make([][]bool, n)
	for i := range fn {
		fn[i] = make([]bool, n)
		tmp[i] = make([]bool, n)
	}
	qrDrawFinder(tmp, fn, 0, 0)
	qrDrawFinder(tmp, fn, 0, n-7)
	qrDrawFinder(tmp, fn, n-7, 0)
	for _, ar := range spec.align {
		for _, ac := range spec.align {
			if (ar <= 8 && ac <= 8) || (ar <= 8 && ac >= n-9) || (ar >= n-9 && ac <= 8) {
				continue
			}
			qrDrawAlign(tmp, fn, ar, ac)
		}
	}
	for i := 8; i < n-8; i++ {
		fn[6][i] = true
		fn[i][6] = true
	}
	qrApplyFormat(tmp, fn, mask)
	qrApplyVersion(tmp, fn, ver)

	// Read zigzag bitstream and unmask.
	totalCW := spec.dataTotal() + (spec.g1Count+spec.g2Count)*spec.ecPer
	cw := make([]byte, totalCW)
	bitIdx := 0
	up := true
	for col := n - 1; col >= 1; col -= 2 {
		if col == 6 {
			col = 5
		}
		for step := 0; step < n; step++ {
			r := step
			if up {
				r = n - 1 - step
			}
			for dc := 0; dc < 2; dc++ {
				c := col - dc
				if fn[r][c] {
					continue
				}
				if bitIdx < totalCW*8 {
					bit := grid[r][c]
					if qrMaskBit(mask, r, c) {
						bit = !bit
					}
					if bit {
						cw[bitIdx/8] |= 1 << (7 - bitIdx%8)
					}
					bitIdx++
				}
			}
		}
		up = !up
	}

	// De-interleave blocks and verify Reed-Solomon parity on every block.
	numBlocks := spec.g1Count + spec.g2Count
	blocks := make([][]byte, numBlocks)
	for i := 0; i < spec.g1Count; i++ {
		blocks[i] = make([]byte, spec.g1Data)
	}
	for i := 0; i < spec.g2Count; i++ {
		blocks[spec.g1Count+i] = make([]byte, spec.g2Data)
	}
	pos := 0
	maxData := spec.g1Data
	if spec.g2Count > 0 && spec.g2Data > maxData {
		maxData = spec.g2Data
	}
	for col := 0; col < maxData; col++ {
		for b := 0; b < numBlocks; b++ {
			if col < len(blocks[b]) {
				blocks[b][col] = cw[pos]
				pos++
			}
		}
	}
	ecBlocks := make([][]byte, numBlocks)
	for b := range ecBlocks {
		ecBlocks[b] = make([]byte, spec.ecPer)
	}
	for col := 0; col < spec.ecPer; col++ {
		for b := 0; b < numBlocks; b++ {
			ecBlocks[b][col] = cw[pos]
			pos++
		}
	}
	var dataStream []byte
	for b := 0; b < numBlocks; b++ {
		wantEC := qrRSRemainder(blocks[b], spec.ecPer)
		if !bytes.Equal(wantEC, ecBlocks[b]) {
			return "", fmt.Errorf("RS parity mismatch in block %d", b)
		}
		dataStream = append(dataStream, blocks[b]...)
	}

	readBits := func(offset, count int) int {
		v := 0
		for i := 0; i < count; i++ {
			idx := offset + i
			v <<= 1
			if (dataStream[idx/8]>>(7-idx%8))&1 != 0 {
				v |= 1
			}
		}
		return v
	}
	mode := readBits(0, 4)
	if mode != 4 {
		return "", fmt.Errorf("unexpected mode %d", mode)
	}
	countBits := 8
	if ver >= 10 {
		countBits = 16
	}
	length := readBits(4, countBits)
	out := make([]byte, length)
	bitPos := 4 + countBits
	for i := 0; i < length; i++ {
		out[i] = byte(readBits(bitPos+i*8, 8))
	}
	return string(out), nil
}

func TestQREncoderDecodeAllVersions(t *testing.T) {
	samples := []struct {
		name    string
		content string
	}{
		{"v1-short", "Hello World"},
		{"v6-boundary-106", strings.Repeat("a", 106)},
		{"v7-boundary-107", strings.Repeat("b", 107)},
		{"v7-totp-122", totpURI("127.0.0.1:7891", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")},
		{"v8-chinese-remark-132", "naive+https://alice:password1234567890@sub.example.org:443?padding=true#%E6%89%8B%E6%9C%BA%E5%AE%B6%E7%94%A8%E8%8A%82%E7%82%B9%E6%B5%8B%E8%AF%95"},
		{"v9-180", strings.Repeat("c", 180)},
		{"v10-210", strings.Repeat("d", 210)},
		{"v11-250", strings.Repeat("e", 250)},
		{"v12-285", strings.Repeat("f", 285)},
		{"v13-330", strings.Repeat("g", 330)},
		{"v14-360", strings.Repeat("h", 360)},
		{"v15-64pwd-20zh", "naive+quic://alice:" + strings.Repeat("P", 64) + "@site.example.org:8443?padding=true#" + strings.Repeat("%E6%B5%8B", 20)},
		{"v16-448", strings.Repeat("z", 448)},
	}
	for _, tc := range samples {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := encodeQR(tc.content)
			if err != nil {
				t.Fatalf("encodeQR failed: %v", err)
			}
			decoded, err := decodeQRForTest(rows)
			if err != nil {
				t.Fatalf("decodeQRForTest failed (size=%d): %v", len(rows), err)
			}
			if decoded != tc.content {
				t.Fatalf("decoded mismatch: got len %d, want len %d", len(decoded), len(tc.content))
			}
		})
	}
	if _, err := encodeQR(""); err == nil {
		t.Fatal("empty content should fail")
	}
	if _, err := encodeQR(strings.Repeat("x", 500)); err == nil {
		t.Fatal("oversized content should return graceful error")
	}
	if qrFormatBits(0) != 0x5412 || qrVersionBits(7) != 0x07C94 {
		t.Fatal("known ISO format/version constants mismatch")
	}
}

func TestExportOversizedQRDoesNotBlockURIOrJSON(t *testing.T) {
	fixture(t)
	local = true
	pw, _ := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	set("admin", string(pw))

	// Construct a valid config whose percent-encoded URI exceeds V16 QR capacity (~450 bytes):
	// 250-char domain + 128-char password + 60-byte UTF-8 remark (180 encoded bytes) > 550 bytes.
	longDomain := strings.Repeat("a", 50) + "." + strings.Repeat("b", 50) + "." + strings.Repeat("c", 50) + "." + strings.Repeat("d", 50) + ".example.org"
	c, _ := current()
	c.Domain = longDomain
	c.Accounts = []Account{{
		ID:       "long1",
		Name:     strings.Repeat("u", 40),
		Password: strings.Repeat("p", 128),
		Remark:   strings.Repeat("中", 20),
		Enabled:  true,
	}}
	b, _ := json.Marshal(c)
	set("config", string(b))

	h := routes()
	lw := httptest.NewRecorder()
	lreq := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"test-password"}`))
	lreq.Header.Set("X-Navie", "1")
	h.ServeHTTP(lw, lreq)
	cookie := lw.Result().Cookies()[0]

	req := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/export?name="+strings.Repeat("u", 40)+"&proto=https", nil)
	req.Header.Set("X-Navie", "1")
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("export should succeed even when QR overflows: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		Listen  string   `json:"listen"`
		Proxy   string   `json:"proxy"`
		URI     string   `json:"uri"`
		QR      []string `json:"qr"`
		QRError string   `json:"qrError"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Listen == "" || out.Proxy == "" || out.URI == "" || out.QRError == "" || len(out.QR) != 0 {
		t.Fatalf("unexpected export payload: %+v", out)
	}
}

func TestTOTPRFC6238AndLoginFlow(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	code, err := totpCodeAt(secret, 59/30)
	if err != nil || code != "287082" {
		t.Fatalf("RFC 6238 step 1 got %q (%v), want 287082", code, err)
	}
	code2, err := totpCodeAt(secret, 1111111109/30)
	if err != nil || code2 != "081804" {
		t.Fatalf("RFC 6238 step 1111111109 got %q (%v), want 081804", code2, err)
	}
	now := time.Unix(1700000100, 0)
	prevCode, _ := totpCodeAt(secret, now.Unix()/30-1)
	if !verifyTOTP(secret, prevCode, now) {
		t.Fatal("expected previous 30s window code accepted")
	}
	if verifyTOTP(secret, "000000", now) && prevCode != "000000" {
		t.Fatal("accepted bogus code")
	}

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

	lw := call("login", `{"Username":"admin","Password":"admin-password-123"}`, nil)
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
		URI    string   `json:"uri"`
		QR     []string `json:"qr"`
	}
	if err := json.Unmarshal(sw.Body.Bytes(), &setupRes); err != nil || setupRes.Secret == "" || len(setupRes.QR) < 21 {
		t.Fatalf("bad totp setup response: %s", sw.Body.String())
	}
	// Independently decode the 2FA QR and verify it matches setupRes.URI verbatim.
	decodedURI, err := decodeQRForTest(setupRes.QR)
	if err != nil || decodedURI != setupRes.URI {
		t.Fatalf("2FA QR failed decode check: %q (%v) want %q", decodedURI, err, setupRes.URI)
	}

	curCode, err := totpCodeAt(setupRes.Secret, time.Now().Unix()/30)
	if err != nil {
		t.Fatal(err)
	}
	ew := call("totp/enable", `{"Code":"`+curCode+`"}`, cookie)
	if ew.Code != 200 || len(ew.Result().Cookies()) != 1 {
		t.Fatalf("totp/enable failed or did not rotate session: %d cookies=%d %s", ew.Code, len(ew.Result().Cookies()), ew.Body.String())
	}
	rotatedCookie := ew.Result().Cookies()[0]
	if oldCheck := call("state", "", cookie); oldCheck.Code != 401 {
		t.Fatalf("pre-2FA cookie must be revoked after totp/enable, got %d", oldCheck.Code)
	}
	if newCheck := call("state", "", rotatedCookie); newCheck.Code != 200 {
		t.Fatalf("rotated cookie after totp/enable must remain valid, got %d %s", newCheck.Code, newCheck.Body.String())
	}
	n1 := call("login", `{"Username":"admin","Password":"admin-password-123"}`, nil)
	if n1.Code != 200 || !strings.Contains(n1.Body.String(), `"needTotp":true`) || len(n1.Result().Cookies()) != 0 {
		t.Fatalf("expected needTotp response without cookie, got %d %s", n1.Code, n1.Body.String())
	}
	if n2 := call("login", `{"Username":"admin","Password":"admin-password-123","Code":"999999"}`, nil); n2.Code != 400 && curCode != "999999" {
		t.Fatalf("expected wrong TOTP rejected, got %d", n2.Code)
	}
	n3 := call("login", `{"Username":"admin","Password":"admin-password-123","Code":"`+curCode+`"}`, nil)
	if n3.Code != 200 || len(n3.Result().Cookies()) != 1 {
		t.Fatalf("expected 2FA login success, got %d %s", n3.Code, n3.Body.String())
	}
	if dw := call("totp/disable", `{"Password":"admin-password-123","Code":"`+curCode+`"}`, n3.Result().Cookies()[0]); dw.Code != 200 {
		t.Fatalf("totp/disable failed: %d %s", dw.Code, dw.Body.String())
	}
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

	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, httptest.NewRequest("GET", "http://127.0.0.1:7891/", nil))
	if w1.Code != 404 {
		t.Fatalf("expected 404 on root, got %d", w1.Code)
	}
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, httptest.NewRequest("GET", "http://127.0.0.1:7891/secret-panel", nil))
	if w2.Code != 302 || w2.Header().Get("Location") != "/secret-panel/" {
		t.Fatalf("expected 302 redirect, got %d %s", w2.Code, w2.Header().Get("Location"))
	}
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, httptest.NewRequest("GET", "http://127.0.0.1:7891/secret-panel/", nil))
	if w3.Code != 200 || !strings.Contains(w3.Body.String(), "assets/") {
		t.Fatalf("expected 200 HTML under prefix, got %d", w3.Code)
	}
	req := httptest.NewRequest("POST", "http://127.0.0.1:7891/secret-panel/api/login", strings.NewReader(`{"Username":"admin","Password":"admin-password-123"}`))
	req.Header.Set("X-Navie", "1")
	w4 := httptest.NewRecorder()
	h.ServeHTTP(w4, req)
	if w4.Code != 200 || len(w4.Result().Cookies()) != 1 || w4.Result().Cookies()[0].Path != "/secret-panel/" {
		t.Fatalf("login under prefix failed: %d %+v", w4.Code, w4.Result().Cookies())
	}
}

func TestRestoreDraftIsolationAndPathAtomicity(t *testing.T) {
	fixture(t)
	local = true
	origService, origRunning, origHealth, origFree, origUDP := service, running, health, portFree, udpPortFree
	defer func() {
		service, running, health, portFree, udpPortFree = origService, origRunning, origHealth, origFree, origUDP
	}()
	_ = os.Mkdir("core", 0750)
	_ = atomic("core/caddy", []byte("bin"), 0750)

	// 1) Live template site is currently running on live.example.org.
	liveCfg, _ := current()
	liveCfg.Domain = "live.example.org"
	liveCfg.Mode = "template"
	liveCfg.Accounts = []Account{{ID: "l1", Name: "liveuser", Password: "live-password-1234", Enabled: true}}
	siteID, err := publish(liveCfg)
	if err != nil {
		t.Fatal(err)
	}
	liveCaddy := render(liveCfg, siteID)
	_ = atomic(conf, liveCaddy, 0640)
	rawLive, _ := json.Marshal(liveCfg)
	set("config", string(rawLive))
	_, _ = setPanelPath("/before/")

	reloads := 0
	running = func() bool { return true }
	portFree = func(int) bool { return true }
	udpPortFree = func(int) bool { return true }
	service = func(op string) error {
		if op == "reload" {
			reloads++
		}
		return nil
	}
	health = func(Config) error { return nil }

	// 2) Import a ZIP backup for another domain whose ZIP bundle does not exist locally.
	zipCfg := liveCfg
	zipCfg.Domain = "zip.example.org"
	zipCfg.Mode = "zip"
	zipCfg.Bundle = strings.Repeat("a", 48)
	zipCfg.Accounts = []Account{{ID: "z1", Name: "zipuser", Password: "zip-password-12345", Remark: "backup", Enabled: true}}
	bk := BackupPayload{
		Format:    "navie-backup",
		Version:   "1.3.0",
		Config:    zipCfg,
		PanelPath: "/after-draft/",
		SHA256:    backupDigest(zipCfg, "/after-draft/"),
	}
	vb, _ := json.Marshal(bk)
	res, err := restoreBackup(bytes.NewReader(vb))
	if err != nil {
		t.Fatalf("draft restore failed: %v", err)
	}
	if res["applied"] != false || res["draft"] != true {
		t.Fatalf("expected draft result: %+v", res)
	}

	// Live config & Caddyfile MUST stay untouched across repeated expire() ticks!
	for i := 0; i < 3; i++ {
		if err := expire(); err != nil {
			t.Fatalf("expire tick %d failed: %v", i, err)
		}
	}
	gotLive, _ := current()
	gotCaddy, _ := os.ReadFile(conf)
	if gotLive.Domain != "live.example.org" || !bytes.Equal(gotCaddy, liveCaddy) || reloads != 0 {
		t.Fatalf("live site mutated by draft! domain=%s reloads=%d", gotLive.Domain, reloads)
	}
	draft, _ := loadDraft()
	if draft == nil || draft.Config.Domain != "zip.example.org" || len(draft.Notes) == 0 {
		t.Fatalf("expected persisted draft: %+v", draft)
	}

	// 3) Failure during live apply must NOT mutate panel path!
	_, _ = setPanelPath("/before/")
	service = func(op string) error {
		if op == "start-check" {
			return errors.New("syntax check failed")
		}
		return nil
	}
	applyCfg := liveCfg
	applyCfg.Domain = "fail.example.org"
	applyCfg.Mode = "template"
	bkFail := BackupPayload{
		Format:    "navie-backup",
		Version:   "1.3.0",
		Config:    applyCfg,
		PanelPath: "/after-fail/",
		SHA256:    backupDigest(applyCfg, "/after-fail/"),
	}
	fb, _ := json.Marshal(bkFail)
	if _, err := restoreBackup(bytes.NewReader(fb)); err == nil {
		t.Fatal("expected restore failure when start-check fails")
	}
	if getPanelPath() != "/before/" {
		t.Fatalf("panel path leaked to %q after failed restore", getPanelPath())
	}
	rawPathDB, _ := get("panel_path")
	if rawPathDB != "/before/" {
		t.Fatalf("panel_path in DB leaked to %q", rawPathDB)
	}

	// 4) Tampered backup rejected.
	tampered := bkFail
	tampered.PanelPath = "/evil/"
	tb, _ := json.Marshal(tampered)
	if _, err := restoreBackup(bytes.NewReader(tb)); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected tamper rejection, got %v", err)
	}

	// 5) Fresh unconfigured backup (empty Domain) can be exported and re-imported cleanly.
	set("config", "")
	_, _ = setPanelPath("/fresh/")
	freshBk, err := exportBackup()
	if err != nil {
		t.Fatal(err)
	}
	freshBytes, _ := json.Marshal(freshBk)
	if res, err := restoreBackup(bytes.NewReader(freshBytes)); err != nil || res["draft"] != true {
		t.Fatalf("fresh empty-domain backup restore failed: %+v %v", res, err)
	}
}

func TestInstallBinaryRespectsRunningState(t *testing.T) {
	for _, tc := range []struct {
		name           string
		wasRunning     bool
		healthFail     bool
		wantRestartCnt int
		wantErr        bool
	}{
		{"running-ok", true, false, 1, false},
		{"running-rollback", true, true, 2, true},
		{"stopped-ok", false, false, 0, false},
		{"stopped-validate-fail", false, false, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture(t)
			origService, origRunning, origHealth := service, running, health
			defer func() { service, running, health = origService, origRunning, origHealth }()
			_ = os.Mkdir("core", 0750)
			_ = atomic("core/caddy", []byte("old-bin"), 0750)
			_ = atomic(conf, []byte("existing-caddyfile"), 0640)
			set("version", "v2.11.6-naive1")

			restarts := 0
			running = func() bool { return tc.wasRunning }
			service = func(op string) error {
				if op == "restart" {
					restarts++
				}
				if tc.name == "stopped-validate-fail" && op == "validate" {
					return errors.New("incompatible")
				}
				return nil
			}
			health = func(Config) error {
				if tc.healthFail && restarts == 1 {
					return errors.New("unhealthy")
				}
				return nil
			}

			err := installBinary("v2.11.7-naive2", []byte("new-bin"))
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
			if restarts != tc.wantRestartCnt {
				t.Fatalf("restart count=%d want=%d", restarts, tc.wantRestartCnt)
			}
			ver, _ := get("version")
			if !tc.wantErr && ver != "v2.11.7-naive2" {
				t.Fatalf("version not updated: %q", ver)
			}
			if tc.wantErr && ver != "v2.11.6-naive1" {
				t.Fatalf("version should stay old on error: %q", ver)
			}
		})
	}
}

func TestExpireOnlyReloadsOnActualAccountExpiry(t *testing.T) {
	fixture(t)
	origService, origRunning := service, running
	defer func() { service, running = origService, origRunning }()
	_ = os.Mkdir("core", 0750)

	c, _ := current()
	c.Domain = "legacy.example.org"
	c.Accounts = []Account{{ID: "a1", Name: "alice", Password: "password-123456", Enabled: true}}
	raw, _ := json.Marshal(c)
	set("config", string(raw))

	// Put a v1.0-style Caddyfile on disk (missing servers block).
	siteID := strings.Repeat("f", 48)
	legacyCaddy := fmt.Sprintf("{\n admin unix//run/navie-core/admin.sock\n}\n:443, legacy.example.org:443 {\n route {\n  forward_proxy {\n   basic_auth alice password-123456\n  }\n  root * /var/lib/navie/public/%s\n  file_server\n }\n}\n", siteID)
	_ = atomic(conf, []byte(legacyCaddy), 0640)

	var ops []string
	running = func() bool { return true }
	service = func(op string) error { ops = append(ops, op); return nil }

	// No account expired -> must NOT rewrite or reload legacy Caddyfile.
	if err := expire(); err != nil {
		t.Fatal(err)
	}
	if len(ops) != 0 {
		t.Fatalf("unexpected service calls on unchanged active accounts: %v", ops)
	}
	got, _ := os.ReadFile(conf)
	if string(got) != legacyCaddy {
		t.Fatal("legacy Caddyfile should not be rewritten when no account expired")
	}

	// Expire alice -> must run start-check then reload and remove basic_auth alice.
	c.Accounts[0].Expires = time.Now().Add(-time.Minute).Format(time.RFC3339)
	raw, _ = json.Marshal(c)
	set("config", string(raw))
	if err := expire(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(ops, ",") != "start-check,reload" {
		t.Fatalf("expected start-check,reload on expiry, got %v", ops)
	}
	got, _ = os.ReadFile(conf)
	if strings.Contains(string(got), "basic_auth alice") {
		t.Fatalf("expired account still in Caddyfile: %s", string(got))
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
	s := string(render(c, "abc"))
	if !strings.Contains(s, "servers :443 {\n  protocols h1 h2 h3\n }") || strings.Contains(s, "grace_period") {
		t.Fatalf("unexpected QUIC Caddyfile: %s", s)
	}
	c.QUIC = false
	if s := string(render(c, "abc")); !strings.Contains(s, "servers :443 {\n  protocols h1 h2\n }") {
		t.Fatalf("expected h1 h2 in Caddyfile: %s", s)
	}
}

func TestTOTPRebindProtectionAndSessionIsolation(t *testing.T) {
	fixture(t)
	local = true
	if err := resetAdminCLI("admin", []byte("totp-guard-password-1")); err != nil {
		t.Fatal(err)
	}
	h := routes()

	call := func(op, body, ip string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/"+op, strings.NewReader(body))
		req.RemoteAddr = ip + ":54321"
		req.Header.Set("X-Navie", "1")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	loginCookie := func(ip string) *http.Cookie {
		t.Helper()
		w := call("login", `{"Username":"admin","Password":"totp-guard-password-1"}`, ip, nil)
		if w.Code != 200 || len(w.Result().Cookies()) != 1 {
			t.Fatalf("login failed: %d %s", w.Code, w.Body.String())
		}
		return w.Result().Cookies()[0]
	}

	cA := loginCookie("192.0.2.80")
	cB := loginCookie("192.0.2.81")
	cIdle := loginCookie("192.0.2.83")

	// 1) Two sessions starting setup concurrently get isolated pending secrets.
	wSetupA := call("totp/setup", "{}", "192.0.2.80", cA)
	wSetupB := call("totp/setup", "{}", "192.0.2.81", cB)
	if wSetupA.Code != 200 || wSetupB.Code != 200 {
		t.Fatalf("setups failed: A=%d B=%d", wSetupA.Code, wSetupB.Code)
	}
	var sA, sB struct{ Secret string }
	_ = json.Unmarshal(wSetupA.Body.Bytes(), &sA)
	_ = json.Unmarshal(wSetupB.Body.Bytes(), &sB)
	if sA.Secret == "" || sB.Secret == "" || sA.Secret == sB.Secret {
		t.Fatalf("expected distinct per-session secrets, got A=%q B=%q", sA.Secret, sB.Secret)
	}

	// Session A cannot confirm using Session B's secret code.
	codeA, _ := totpCodeAt(sA.Secret, time.Now().Unix()/30)
	codeB, _ := totpCodeAt(sB.Secret, time.Now().Unix()/30)
	if codeA != codeB {
		if w := call("totp/enable", `{"Code":"`+codeB+`"}`, "192.0.2.80", cA); w.Code != 400 {
			t.Fatalf("session A accepted session B code: %d", w.Code)
		}
	}

	// Expired pending setup for Session B fails without affecting Session A's pending setup.
	pendingMu.Lock()
	eB := pendingTOTPs[cB.Value]
	eB.expires = time.Now().Add(-time.Minute)
	pendingTOTPs[cB.Value] = eB
	pendingMu.Unlock()
	if w := call("totp/enable", `{"Code":"`+codeB+`"}`, "192.0.2.81", cB); w.Code != 400 {
		t.Fatalf("expired setup should fail: %d", w.Code)
	}
	// Re-create valid pending setup for Session B so we can race parallel first-time bindings.
	wSetupB2 := call("totp/setup", "{}", "192.0.2.81", cB)
	if wSetupB2.Code != 200 {
		t.Fatalf("setup B2 failed: %d", wSetupB2.Code)
	}
	_ = json.Unmarshal(wSetupB2.Body.Bytes(), &sB)
	codeB, _ = totpCodeAt(sB.Secret, time.Now().Unix()/30)

	// 2) Parallel first-time binding race: exactly ONE succeeds (200 + rotated cookie) and ONE conflicts (409 + no cookie).
	var wg sync.WaitGroup
	wg.Add(2)
	release := make(chan struct{})
	beforeTOTPCommit = func() {
		wg.Done()
		<-release
	}
	type res struct {
		name      string
		ip        string
		oldCookie *http.Cookie
		secret    string
		rec       *httptest.ResponseRecorder
	}
	ch := make(chan res, 2)
	go func() {
		ch <- res{"A", "192.0.2.80", cA, sA.Secret, call("totp/enable", `{"Code":"`+codeA+`"}`, "192.0.2.80", cA)}
	}()
	go func() {
		ch <- res{"B", "192.0.2.81", cB, sB.Secret, call("totp/enable", `{"Code":"`+codeB+`"}`, "192.0.2.81", cB)}
	}()
	wg.Wait()
	close(release)
	r1, r2 := <-ch, <-ch
	beforeTOTPCommit = nil

	var winner, loser res
	switch {
	case r1.rec.Code == 200 && r2.rec.Code == 409:
		winner, loser = r1, r2
	case r2.rec.Code == 200 && r1.rec.Code == 409:
		winner, loser = r2, r1
	default:
		t.Fatalf("expected exactly one 200 and one 409 for parallel TOTP bind, got %s=%d(%s) %s=%d(%s)",
			r1.name, r1.rec.Code, r1.rec.Body.String(), r2.name, r2.rec.Code, r2.rec.Body.String())
	}
	if len(winner.rec.Result().Cookies()) != 1 {
		t.Fatalf("winning totp/enable must issue a rotated session cookie, got %d", len(winner.rec.Result().Cookies()))
	}
	if len(loser.rec.Result().Cookies()) != 0 {
		t.Fatalf("losing totp/enable must not issue any cookie, got %d", len(loser.rec.Result().Cookies()))
	}
	winCookie := winner.rec.Result().Cookies()[0]
	if winCookie.Value == winner.oldCookie.Value {
		t.Fatal("winning session cookie was not rotated")
	}

	// 3) First-time 2FA activation MUST immediately revoke ALL pre-2FA sessions (winner's old cookie, loser, and idle browser).
	if w := call("state", "", winner.ip, winner.oldCookie); w.Code != 401 {
		t.Fatalf("winner's pre-2FA cookie must be revoked (401), got %d", w.Code)
	}
	if w := call("state", "", loser.ip, loser.oldCookie); w.Code != 401 {
		t.Fatalf("loser's pre-2FA session must be revoked (401), got %d", w.Code)
	}
	if w := call("totp/setup", "{}", loser.ip, loser.oldCookie); w.Code != 401 {
		t.Fatalf("loser's pre-2FA session must get 401 on totp/setup, got %d", w.Code)
	}
	if w := call("state", "", "192.0.2.83", cIdle); w.Code != 401 {
		t.Fatalf("other pre-2FA browser session must be revoked (401), got %d", w.Code)
	}
	// Revoked browser attempting password-only login cannot regain admin access.
	if w := call("login", `{"Username":"admin","Password":"totp-guard-password-1"}`, loser.ip, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"needTotp":true`) || len(w.Result().Cookies()) != 0 {
		t.Fatalf("password-only relogin must require 2FA without issuing cookies: %d %s", w.Code, w.Body.String())
	}

	// 4) Winner's rotated session remains valid for management, while rebinding 2FA from ANY valid session MUST return 409.
	if w := call("state", "", winner.ip, winCookie); w.Code != 200 {
		t.Fatalf("winner's rotated session must remain valid, got %d %s", w.Code, w.Body.String())
	}
	if w := call("totp/setup", "{}", winner.ip, winCookie); w.Code != 409 {
		t.Fatalf("re-running totp/setup while enabled must return 409, got %d %s", w.Code, w.Body.String())
	}
	// Injecting a rogue pending entry still cannot overwrite enabled 2FA on totp/enable.
	rogueSecret := generateTOTPSecret()
	rogueCode, _ := totpCodeAt(rogueSecret, time.Now().Unix()/30)
	pendingMu.Lock()
	pendingTOTPs[winCookie.Value] = pendingTOTPEntry{secret: rogueSecret, expires: time.Now().Add(5 * time.Minute)}
	pendingMu.Unlock()
	if w := call("totp/enable", `{"Code":"`+rogueCode+`"}`, winner.ip, winCookie); w.Code != 409 {
		t.Fatalf("re-enabling TOTP while already enabled must return 409, got %d %s", w.Code, w.Body.String())
	}

	// Verify active secret is unchanged and still authenticates fresh 2FA logins (and fresh session also gets 409 on rebind).
	st, err := loadTOTP()
	if err != nil || !st.Enabled || st.Secret != winner.secret {
		t.Fatalf("active TOTP mutated: got %+v want secret %q", st, winner.secret)
	}
	winCode, _ := totpCodeAt(winner.secret, time.Now().Unix()/30)
	wFresh := call("login", `{"Username":"admin","Password":"totp-guard-password-1","Code":"`+winCode+`"}`, "192.0.2.82", nil)
	if wFresh.Code != 200 || len(wFresh.Result().Cookies()) != 1 {
		t.Fatalf("original authenticator should still work: %d %s", wFresh.Code, wFresh.Body.String())
	}
	if w := call("totp/setup", "{}", "192.0.2.82", wFresh.Result().Cookies()[0]); w.Code != 409 {
		t.Fatalf("fresh 2FA session must also get 409 on totp/setup, got %d %s", w.Code, w.Body.String())
	}

	// Disabling requires valid password + existing TOTP code; afterwards fresh binding works again.
	if w := call("totp/disable", `{"Password":"wrong-password","Code":"`+winCode+`"}`, winner.ip, winCookie); w.Code != 400 {
		t.Fatalf("disable with wrong password should fail: %d", w.Code)
	}
	if w := call("totp/disable", `{"Password":"totp-guard-password-1","Code":"`+winCode+`"}`, winner.ip, winCookie); w.Code != 200 {
		t.Fatalf("valid disable failed: %d %s", w.Code, w.Body.String())
	}
	if w := call("totp/setup", "{}", winner.ip, winCookie); w.Code != 200 {
		t.Fatalf("setup after disable should succeed: %d %s", w.Code, w.Body.String())
	}
}

func TestSyncCoreBeforeStartAndFailClosed(t *testing.T) {
	// Verify systemd unit files wire navie-sync.service before navie-core.service before chdir into temp dir.
	coreUnit, err := os.ReadFile("navie-core.service")
	if err != nil {
		t.Fatalf("read navie-core.service: %v", err)
	}
	syncUnit, err := os.ReadFile("navie-sync.service")
	if err != nil {
		t.Fatalf("read navie-sync.service: %v", err)
	}
	if !strings.Contains(string(coreUnit), "Requires=navie-sync.service") ||
		!strings.Contains(string(coreUnit), "After=network-online.target navie-sync.service") {
		t.Fatalf("navie-core.service missing pre-start sync dependency:\n%s", string(coreUnit))
	}
	for _, want := range []string{"Type=oneshot", "RemainAfterExit=no", "User=navie", "ExecStart=/usr/local/lib/navie/panel sync-core"} {
		if !strings.Contains(string(syncUnit), want) {
			t.Fatalf("navie-sync.service missing %q:\n%s", want, string(syncUnit))
		}
	}

	fixture(t)
	local = true
	origService, origRunning, origHealth, origFree, origUDP := service, running, health, portFree, udpPortFree
	defer func() {
		service, running, health, portFree, udpPortFree = origService, origRunning, origHealth, origFree, origUDP
	}()
	if err := resetAdminCLI("admin", []byte("sync-core-password-1")); err != nil {
		t.Fatal(err)
	}
	_ = os.Mkdir("core", 0750)
	_ = atomic("core/caddy", []byte("bin"), 0750)

	// 1) Stopped core: one account expires during downtime while another active account + template site stay valid.
	cfg, _ := current()
	cfg.Domain = "sync.example.org"
	cfg.Mode = "template"
	cfg.Title = "Real Site"
	cfg.Accounts = []Account{
		{ID: "e1", Name: "expired_user", Password: "expired-password-123", Enabled: true},
		{ID: "a1", Name: "active_user", Password: "active-password-1234", Enabled: true},
	}
	siteID, err := publish(cfg)
	if err != nil {
		t.Fatal(err)
	}
	staleCaddy := render(cfg, siteID)
	if !strings.Contains(string(staleCaddy), "basic_auth expired_user") || !strings.Contains(string(staleCaddy), "basic_auth active_user") {
		t.Fatalf("expected both accounts in initial Caddyfile: %s", string(staleCaddy))
	}
	_ = atomic(conf, staleCaddy, 0640)

	// Mark expired_user as expired while core is stopped.
	cfg.Accounts[0].Expires = time.Now().Add(-2 * time.Minute).Format(time.RFC3339)
	raw, _ := json.Marshal(cfg)
	set("config", string(raw))

	var ops []string
	running = func() bool { return false }
	service = func(op string) error { ops = append(ops, op); return nil }

	// Runtime expire() is a no-op while stopped.
	if err := expire(); err != nil {
		t.Fatal(err)
	}
	if len(ops) != 0 {
		t.Fatalf("expire() should skip stopped core, got ops=%v", ops)
	}

	// Pre-start sync (simulating navie-sync.service / panel sync-core when navie.service is stopped) strips expired_user.
	if err := syncCoreBeforeStart(true); err != nil {
		t.Fatalf("syncCoreBeforeStart failed: %v", err)
	}
	if strings.Join(ops, ",") != "start-check" {
		t.Fatalf("expected start-check during pre-start sync, got %v", ops)
	}
	synced, _ := os.ReadFile(conf)
	if strings.Contains(string(synced), "expired_user") {
		t.Fatalf("expired_user still present after pre-start sync: %s", string(synced))
	}
	if !strings.Contains(string(synced), "basic_auth active_user active-password-1234") ||
		!strings.Contains(string(synced), "/var/lib/navie/public/"+siteID) ||
		!strings.Contains(string(synced), "file_server") {
		t.Fatalf("active account or real site lost after pre-start sync: %s", string(synced))
	}

	// Second call is an idempotent no-op.
	ops = nil
	if err := syncCoreBeforeStart(true); err != nil {
		t.Fatalf("idempotent syncCoreBeforeStart failed: %v", err)
	}
	if len(ops) != 0 {
		t.Fatalf("expected no-op on already-synced Caddyfile, got %v", ops)
	}

	// 2) Web panel /api/start and /api/restart MUST sync BEFORE invoking service("start") / service("restart").
	h := routes()
	post := func(op, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/"+op, strings.NewReader(body))
		req.Header.Set("X-Navie", "1")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	lw := post("login", `{"Username":"admin","Password":"sync-core-password-1"}`, nil)
	if lw.Code != 200 {
		t.Fatalf("login failed: %d", lw.Code)
	}
	cookie := lw.Result().Cookies()[0]

	// Expire active_user too while Caddyfile still contains it.
	cfg.Accounts[1].Expires = time.Now().Add(-time.Minute).Format(time.RFC3339)
	raw, _ = json.Marshal(cfg)
	set("config", string(raw))

	ops = nil
	var caddyAtStart string
	service = func(op string) error {
		ops = append(ops, op)
		if op == "reload-or-restart" || op == "restart" {
			b, _ := os.ReadFile(conf)
			caddyAtStart = string(b)
		}
		return nil
	}
	if w := post("start", "", cookie); w.Code != 200 {
		t.Fatalf("/api/start failed: %d %s", w.Code, w.Body.String())
	}
	if strings.Join(ops, ",") != "start-check,reload-or-restart" {
		t.Fatalf("expected start-check before start, got %v", ops)
	}
	if strings.Contains(caddyAtStart, "basic_auth ") || !strings.Contains(caddyAtStart, "/var/lib/navie/public/"+siteID) {
		t.Fatalf("Caddyfile at listen time still had expired credentials or lost site:\n%s", caddyAtStart)
	}

	// Put stale Caddyfile with an expired user back and verify /api/restart also syncs before restart.
	_ = atomic(conf, staleCaddy, 0640)
	ops = nil
	caddyAtStart = ""
	if w := post("restart", "", cookie); w.Code != 200 {
		t.Fatalf("/api/restart failed: %d %s", w.Code, w.Body.String())
	}
	if strings.Join(ops, ",") != "start-check,restart" {
		t.Fatalf("expected start-check before restart, got %v", ops)
	}
	if strings.Contains(caddyAtStart, "basic_auth ") {
		t.Fatalf("Caddyfile at restart time still had expired credentials:\n%s", caddyAtStart)
	}

	// 3) Fail-closed checks: if start-check fails, or DB config is corrupt/empty, core MUST NOT start.
	_ = atomic(conf, staleCaddy, 0640)
	ops = nil
	service = func(op string) error {
		ops = append(ops, op)
		if op == "start-check" {
			return errors.New("syntax check failed")
		}
		return nil
	}
	if w := post("start", "", cookie); w.Code != 400 {
		t.Fatalf("expected 400 when start-check fails, got %d %s", w.Code, w.Body.String())
	}
	if strings.Join(ops, ",") != "start-check" {
		t.Fatalf("core start MUST NOT run when start-check fails, got %v", ops)
	}

	// Missing/corrupt DB config fails closed.
	service = func(op string) error { ops = append(ops, op); return nil }
	set("config", "")
	ops = nil
	if w := post("start", "", cookie); w.Code != 400 {
		t.Fatalf("expected fail-closed 400 on missing DB config, got %d %s", w.Code, w.Body.String())
	}
	if len(ops) != 0 {
		t.Fatalf("core start MUST NOT run when DB config is missing, got %v", ops)
	}
	set("config", "{broken-json")
	if err := syncCoreBeforeStart(true); err == nil {
		t.Fatal("expected fail-closed error on corrupt DB config")
	}

	// Missing ZIP bundle fails closed.
	badZipCfg := Config{
		Domain:   "zip.example.org",
		Port:     443,
		Cert:     "auto",
		Mode:     "zip",
		Bundle:   strings.Repeat("b", 48),
		Accounts: []Account{{ID: "z1", Name: "z", Password: "zip-password-1234", Enabled: true, Expires: time.Now().Add(-time.Minute).Format(time.RFC3339)}},
	}
	rawZip, _ := json.Marshal(badZipCfg)
	set("config", string(rawZip))
	if err := syncCoreBeforeStart(true); err == nil {
		t.Fatal("expected fail-closed error on missing zip bundle")
	}

	// 4) apply() from stopped core coordinates with navie-sync.service via the active apply lease so pre-commit DB does not overwrite new Caddyfile.
	raw, _ = json.Marshal(cfg)
	set("config", string(raw))
	portFree = func(int) bool { return true }
	udpPortFree = func(int) bool { return true }
	health = func(Config) error { return nil }
	running = func() bool { return false }

	nextCfg := cfg
	nextCfg.Accounts = []Account{{ID: "n1", Name: "brand_new", Password: "brand-new-password-1", Enabled: true}}
	var caddyDuringApplyStart string
	service = func(op string) error {
		if op == "start" {
			// Simulate systemd executing navie-sync.service (panel sync-core) before caddy starts!
			if syncErr := syncCoreBeforeStart(true); syncErr != nil {
				return syncErr
			}
			b, _ := os.ReadFile(conf)
			caddyDuringApplyStart = string(b)
		}
		return nil
	}
	if _, err := apply(nextCfg); err != nil {
		t.Fatalf("apply from stopped core failed: %v", err)
	}
	if !strings.Contains(caddyDuringApplyStart, "basic_auth brand_new brand-new-password-1") {
		t.Fatalf("navie-sync.service clobbered apply() staged Caddyfile:\n%s", caddyDuringApplyStart)
	}
	if journal, err := readApplyJournal(); err != nil || journal != nil {
		t.Fatal("expected atomic commit to clear the apply journal", err)
	}
}
