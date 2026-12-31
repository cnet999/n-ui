package main

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"golang.org/x/crypto/bcrypt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestApplyRollback(t *testing.T) {
	fixture(t)
	origService, origRunning, origHealth, origVerify, origFree, origUDP := service, running, health, verify, portFree, udpPortFree
	defer func() {
		service, running, health, verify, portFree, udpPortFree = origService, origRunning, origHealth, origVerify, origFree, origUDP
	}()
	if e := os.Mkdir("core", 0750); e != nil {
		t.Fatal(e)
	}
	if e := atomic("core/caddy", []byte("fixture"), 0750); e != nil {
		t.Fatal(e)
	}
	c, err := current()
	if err != nil {
		t.Fatal(err)
	}
	c.Domain = "test.example.org"
	c.Title = "old"
	data, _ := json.Marshal(c)
	if e := set("config", string(data)); e != nil {
		t.Fatal(e)
	}
	if e := atomic(conf, []byte("old"), 0640); e != nil {
		t.Fatal(e)
	}
	var actions []string
	running = func() bool { return true }
	portFree = func(int) bool { return true }
	udpPortFree = func(int) bool { return true }
	service = func(s string) error { actions = append(actions, s); return nil }
	health = func(Config) error { return errors.New("health failure") }
	verifyCalls := 0
	verify = func(c Config) error {
		if c.Title != "old" {
			t.Fatal("wrong recovery target")
		}
		verifyCalls++
		if verifyCalls < 2 {
			return errors.New("still restarting")
		}
		return nil
	}
	c.Title = "next"
	if _, e := apply(c); e == nil || !strings.Contains(e.Error(), "已恢复") {
		t.Fatalf("rollback: %v", e)
	}
	d, _ := os.ReadFile(conf)
	got, _ := current()
	if string(d) != "old" || got.Title != "old" || strings.Join(actions, ",") != "start-check,reload,reload-or-restart" || verifyCalls != 2 {
		t.Fatal(actions, string(d), verifyCalls)
	}
	health = func(Config) error { return nil }
	if _, e := apply(c); e != nil {
		t.Fatal(e)
	}
	got, _ = current()
	if got.Title != "next" {
		t.Fatal(got.Title)
	}
	before, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TRIGGER fail_journal BEFORE INSERT ON kv WHEN NEW.k='pending_apply' BEGIN SELECT RAISE(ABORT,'journal unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	c.Title = "uncommitted"
	actions = nil
	if _, err := apply(c); err == nil || !strings.Contains(err.Error(), "journal unavailable") {
		t.Fatalf("expected journal failure: %v", err)
	}
	after, err := os.ReadFile(conf)
	if err != nil || string(before) != string(after) || strings.Join(actions, ",") != "start-check" {
		t.Fatal("journal failure changed live configuration", err, actions)
	}
}

func fixture(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	if e := openDB(); e != nil {
		t.Fatal(e)
	}
	auth.Lock()
	clear(sessions)
	clear(attempts)
	clear(secAttempts)
	auth.Unlock()
	invalidateExpiryCache()
	taskMu.Lock()
	currentJob = nil
	taskMu.Unlock()
	pathMu.Lock()
	cachedPath = ""
	pathMu.Unlock()
	clearPendingTOTPs("")
	beforeCredentialsCommit = nil
	beforeLoginIssue = nil
	beforeTOTPCommit = nil
	t.Cleanup(func() {
		beforeCredentialsCommit = nil
		beforeLoginIssue = nil
		beforeTOTPCommit = nil
		clearPendingTOTPs("")
		db.Close()
	})
}

func TestSessions(t *testing.T) {
	fixture(t)
	local = true
	pw, _ := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	set("admin", string(pw))
	h := routes()
	var cookie *http.Cookie
	call := func(op, body string, expected int) {
		req := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/"+op, strings.NewReader(body))
		req.Header.Set("X-Navie", "1")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != expected {
			t.Fatalf("%s: %d %s", op, w.Code, w.Body)
		}
		if op == "login" && expected == 200 {
			cookie = w.Result().Cookies()[0]
			if !cookie.HttpOnly {
				t.Fatal("cookie")
			}
		}
		if op == "state" && strings.Contains(w.Body.String(), "hidden-password") {
			t.Fatal("leaked secret")
		}
	}
	c, _ := current()
	c.Domain = "app.example.org"
	c.Accounts = []Account{{ID: "acc1", Name: "a", Password: "hidden-password", Enabled: true}}
	b, _ := json.Marshal(c)
	set("config", string(b))
	call("state", "", 401)
	call("login", "{}", 400)
	call("login", `{"Username":"wronguser","Password":"test-password"}`, 400)
	call("login", `{"Username":"admin","Password":"test-password"}`, 200)
	call("state", "", 200)
	call("export?name=a", "", 200)
	call("export?name=a&proto=quic", "", 200)
	c.QUIC = false
	b2, _ := json.Marshal(c)
	set("config", string(b2))
	call("export?name=a&proto=quic", "", 400)
	call("apply", "{}", 409)
	call("logout", "", 200)
	call("state", "", 401)
	req := httptest.NewRequest("GET", "http://127.0.0.1:7891/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "assets/") {
		t.Fatal("missing embedded UI")
	}
}

func TestLoginRateLimitPerIPAndPasswordChange(t *testing.T) {
	fixture(t)
	local = true
	pw, _ := bcrypt.GenerateFromPassword([]byte("initial-password"), bcrypt.MinCost)
	set("admin", string(pw))
	h := routes()

	post := func(op, body, ip string, cookie *http.Cookie) *httptest.ResponseRecorder {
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

	// Exhaust 8 failures from IP A (mix of wrong username and wrong password must yield identical error).
	for i := 0; i < 8; i++ {
		body := `{"Username":"admin","Password":"wrong"}`
		if i%2 == 1 {
			body = `{"Username":"nonexistent","Password":"initial-password"}`
		}
		w := post("login", body, "192.0.2.10", nil)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "用户名或口令错误") {
			t.Fatalf("attempt %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	// IP A is now locked out.
	if w := post("login", `{"Username":"admin","Password":"initial-password"}`, "192.0.2.10", nil); w.Code != 400 || !strings.Contains(w.Body.String(), "登录尝试过多") {
		t.Fatalf("expected IP A lockout, got %d %s", w.Code, w.Body.String())
	}
	// IP B must still be able to log in with legacy default username "admin".
	w1 := post("login", `{"Username":"admin","Password":"initial-password"}`, "192.0.2.20", nil)
	if w1.Code != 200 {
		t.Fatalf("IP B blocked by IP A failures: %d %s", w1.Code, w1.Body.String())
	}
	cookieB1 := w1.Result().Cookies()[0]

	// Create a second session from IP C.
	w2 := post("login", `{"Username":"admin","Password":"initial-password"}`, "192.0.2.30", nil)
	if w2.Code != 200 {
		t.Fatalf("IP C login failed: %d", w2.Code)
	}
	cookieC := w2.Result().Cookies()[0]

	// Oversized login payload rejected cleanly.
	big := strings.Repeat("a", 80<<10)
	if w := post("login", big, "192.0.2.40", nil); w.Code != 400 {
		t.Fatalf("oversized login: %d", w.Code)
	}

	// Change password via legacy /api/password endpoint.
	if w := post("password", `{"Current":"wrong","Next":"brand-new-password-123"}`, "192.0.2.20", cookieB1); w.Code != 400 {
		t.Fatalf("wrong current pwd should fail: %d", w.Code)
	}
	if w := post("password", `{"Current":"initial-password","Next":"short"}`, "192.0.2.20", cookieB1); w.Code != 400 {
		t.Fatalf("short new pwd should fail: %d", w.Code)
	}
	wp := post("password", `{"Current":"initial-password","Next":"brand-new-password-123"}`, "192.0.2.20", cookieB1)
	if wp.Code != 200 || len(wp.Result().Cookies()) != 1 {
		t.Fatalf("password change failed: %d %s", wp.Code, wp.Body.String())
	}
	newCookieB := wp.Result().Cookies()[0]

	// Old session C must be revoked, while rotated session B works.
	if w := post("state", "", "192.0.2.30", cookieC); w.Code != 401 {
		t.Fatalf("expected old session revoked, got %d", w.Code)
	}
	if w := post("state", "", "192.0.2.20", newCookieB); w.Code != 200 {
		t.Fatalf("expected rotated session valid, got %d", w.Code)
	}
	// New password works for fresh login with default username "admin".
	if w := post("login", `{"Username":"admin","Password":"brand-new-password-123"}`, "192.0.2.30", nil); w.Code != 200 {
		t.Fatalf("login with new password failed: %d %s", w.Code, w.Body.String())
	}

	// Test /api/credentials: invalid username rejected, no-op rejected, username-only update, combined update.
	if w := post("credentials", `{"Current":"brand-new-password-123","Username":"ab"}`, "192.0.2.20", newCookieB); w.Code != 400 {
		t.Fatalf("too-short username should fail: %d", w.Code)
	}
	if w := post("credentials", `{"Current":"brand-new-password-123","Username":"admin"}`, "192.0.2.20", newCookieB); w.Code != 400 {
		t.Fatalf("unchanged credentials should fail: %d", w.Code)
	}
	wu := post("credentials", `{"Current":"brand-new-password-123","Username":"ops_lead"}`, "192.0.2.20", newCookieB)
	if wu.Code != 200 || len(wu.Result().Cookies()) != 1 || !strings.Contains(wu.Body.String(), `"adminUser":"ops_lead"`) {
		t.Fatalf("username-only update failed: %d %s", wu.Code, wu.Body.String())
	}
	cookieB2 := wu.Result().Cookies()[0]
	// Old username "admin" must now be rejected.
	if w := post("login", `{"Username":"admin","Password":"brand-new-password-123"}`, "192.0.2.31", nil); w.Code != 400 {
		t.Fatalf("old username should fail: %d", w.Code)
	}
	// Combined username + password update.
	wb := post("credentials", `{"Current":"brand-new-password-123","Username":"root.panel","Next":"final-super-password-99"}`, "192.0.2.20", cookieB2)
	if wb.Code != 200 || len(wb.Result().Cookies()) != 1 || !strings.Contains(wb.Body.String(), `"passwordChanged":true`) {
		t.Fatalf("combined credentials update failed: %d %s", wb.Code, wb.Body.String())
	}
	if w := post("login", `{"Username":"root.panel","Password":"final-super-password-99"}`, "192.0.2.32", nil); w.Code != 200 {
		t.Fatalf("login with new username+password failed: %d %s", w.Code, w.Body.String())
	}
}

func TestAccountRenamePreservesPassword(t *testing.T) {
	fixture(t)
	local = true
	origService, origRunning, origHealth, origFree := service, running, health, portFree
	defer func() { service, running, health, portFree = origService, origRunning, origHealth, origFree }()
	running = func() bool { return true }
	portFree = func(int) bool { return true }
	udpPortFree = func(int) bool { return true }
	service = func(string) error { return nil }
	health = func(Config) error { return nil }
	_ = os.Mkdir("core", 0750)
	_ = atomic("core/caddy", []byte("bin"), 0750)

	pw, _ := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	set("admin", string(pw))
	c, _ := current()
	c.Domain = "app.example.org"
	c.Accounts = []Account{{ID: "id-1", Name: "alice", Password: "secret-password-1234", Enabled: true}}
	b, _ := json.Marshal(c)
	set("config", string(b))

	h := routes()
	loginReq := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"test-password"}`))
	loginReq.Header.Set("X-Navie", "1")
	lw := httptest.NewRecorder()
	h.ServeHTTP(lw, loginReq)
	cookie := lw.Result().Cookies()[0]

	rev, _ := revision()
	c.Accounts[0].Name = "alice-renamed"
	c.Accounts[0].Password = ""
	payload, _ := json.Marshal(map[string]any{"Config": c, "Revision": rev})
	req := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/apply", bytes.NewReader(payload))
	req.Header.Set("X-Navie", "1")
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("rename apply failed: %d %s", w.Code, w.Body.String())
	}
	saved, _ := current()
	if len(saved.Accounts) != 1 || saved.Accounts[0].Name != "alice-renamed" || saved.Accounts[0].Password != "secret-password-1234" {
		t.Fatalf("unexpected saved account: %+v", saved.Accounts)
	}
}

func TestAccess(t *testing.T) {
	fixture(t)
	c, _ := current()
	c.Domain = "App.Example.ORG"
	c.Accounts = []Account{{ID: "1", Name: "a", Password: "password-12345", Enabled: true}, {ID: "2", Name: "b", Password: "password-56789", Expires: time.Now().Add(-time.Minute).Format(time.RFC3339), Enabled: true}}
	if e := validate(c); e != nil {
		t.Fatal(e)
	}
	s := string(render(c, "site"))
	if strings.Count(s, "basic_auth") != 1 || !strings.Contains(s, "basic_auth a") || strings.Contains(s, "grace_period") || !strings.Contains(s, "app.example.org:443") {
		t.Fatal(s)
	}
	c.Domain = "site.xn--fiqs8s"
	if e := validate(c); e != nil {
		t.Fatalf("punycode TLD should pass: %v", e)
	}
	c.Domain = "app.example.org"
	c.Accounts[0].Enabled = false
	s = string(render(c, "site"))
	if strings.Contains(s, "forward_proxy") || !strings.Contains(s, "file_server") {
		t.Fatal(s)
	}
	c.Accounts[0].Name = "a\n}"
	if validate(c) == nil {
		t.Fatal("injection")
	}
	c.Accounts = nil
	c.Mode = "reverse"
	for _, okUpstream := range []string{
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
		"https://example.org",
		"https://example.org:443",
	} {
		c.Upstream = okUpstream
		if e := validate(c); e != nil {
			t.Fatalf("valid upstream %q rejected: %v", okUpstream, e)
		}
	}
	c.Upstream = "https://example.org"
	if out := string(render(c, "site")); !strings.Contains(out, "header_up Host {upstream_hostport}") {
		t.Fatalf("external reverse_proxy missing Host header_up: %s", out)
	}
	c.Upstream = "http://127.0.0.1:8080"
	if out := string(render(c, "site")); strings.Contains(out, "header_up Host") {
		t.Fatalf("local reverse_proxy should preserve original Host: %s", out)
	}
	for _, badUpstream := range []string{
		"http://localhost:7891",
		"http://127.0.0.1:07891",
		"http://127.0.0.1:443",
		"https://app.example.org:443",
		"https://example.org/path",
		"ftp://example.org:21",
		"https://example.org\n}",
	} {
		c.Upstream = badUpstream
		if validate(c) == nil {
			t.Fatalf("bad upstream %q should be rejected", badUpstream)
		}
	}
	c.Mode = "template"
	c.Title = "<script>alert(1)</script>"
	id, e := publish(c)
	if e != nil {
		t.Fatal(e)
	}
	data, _ := os.ReadFile("public/" + id + "/index.html")
	if bytes.Contains(data, []byte("<script>")) {
		t.Fatal("template escape")
	}
}

func TestProcListening(t *testing.T) {
	dir := t.TempDir()
	tcp4 := filepath.Join(dir, "tcp")
	tcp6 := filepath.Join(dir, "tcp6")
	os.WriteFile(tcp4, []byte(strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345",
		"   1: 0100007F:0050 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 12346",
	}, "\n")+"\n"), 0644)
	os.WriteFile(tcp6, []byte(strings.Join([]string{
		"  sl  local_address                         remote_address                        st",
		"   0: 00000000000000000000000000000000:20FB 00000000000000000000000000000000:0000 0A",
	}, "\n")+"\n"), 0644)

	if inUse, ok := procListening(443, tcp4, tcp6); !ok || !inUse {
		t.Fatalf("port 443 should be detected in use: inUse=%v ok=%v", inUse, ok)
	}
	if inUse, ok := procListening(8443, tcp4, tcp6); !ok || !inUse {
		t.Fatalf("port 8443 IPv6 should be detected in use: inUse=%v ok=%v", inUse, ok)
	}
	if inUse, ok := procListening(80, tcp4, tcp6); !ok || inUse {
		t.Fatalf("port 80 ESTABLISHED should NOT count as listening: inUse=%v ok=%v", inUse, ok)
	}
	if inUse, ok := procListening(9443, tcp4, tcp6); !ok || inUse {
		t.Fatalf("port 9443 should be free: inUse=%v ok=%v", inUse, ok)
	}
}

func TestProbeSelfSignedCert(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privBytes, _ := x509.MarshalECPrivateKey(key)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		DNSNames:     []string{"self.example.org"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes})
	chainPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	os.WriteFile(chainPath, certPEM, 0600)
	os.WriteFile(keyPath, keyPEM, 0600)

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	statusCode := 200
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(statusCode)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.StartTLS()
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	cfg := Config{Domain: "self.example.org", Port: port, Cert: "file", Chain: chainPath, Key: keyPath, Mode: "reverse"}
	if err := probeSite(cfg); err != nil {
		t.Fatalf("self-signed cert probe should pass: %v", err)
	}
	statusCode = 502
	if err := probeSite(cfg); err == nil || !strings.Contains(err.Error(), "反代后端返回 HTTP 502") {
		t.Fatalf("expected 502 reverse proxy error, got %v", err)
	}
}

func TestCheckPluginOption(t *testing.T) {
	cfScript := []byte("dns_cf_info='CloudFlare\nOptions:\n  CF_Key API Key\n  CF_Email Email\nOptionsAlt:\n  CF_Token API Token\n  CF_Account_ID Account ID\n'\n")
	aliScript := []byte("dns_ali_info='Ali\nOptions:\nAli_Key Key\n\tAli_Secret Secret\n'\n")
	hwScript := []byte("dns_huaweicloud_info='Huawei\nOptions:\n HUAWEICLOUD_Username User\n'\nHUAWEICLOUD_Region=$(_readaccountconf_mutable HUAWEICLOUD_Region)\n")

	for _, tc := range []struct {
		script []byte
		key    string
		want   bool
	}{
		{cfScript, "CF_Token", true},
		{cfScript, "CF_Account_ID", true},
		{aliScript, "Ali_Key", true},
		{aliScript, "Ali_Secret", true},
		{hwScript, "HUAWEICLOUD_Username", true},
		{hwScript, "HUAWEICLOUD_Region", true},
		{cfScript, "LD_PRELOAD", false},
		{cfScript, "BASH_ENV", false},
		{cfScript, "HTTP_PROXY", false},
		{cfScript, "UNDECLARED_Key", false},
	} {
		if got := checkPluginOption(tc.script, tc.key); got != tc.want {
			t.Errorf("checkPluginOption(%q) = %v, want %v", tc.key, got, tc.want)
		}
	}
}

func TestAsyncTaskNonBlocking(t *testing.T) {
	fixture(t)
	local = true
	pw, _ := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	set("admin", string(pw))
	h := routes()

	loginReq := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"test-password"}`))
	loginReq.Header.Set("X-Navie", "1")
	lw := httptest.NewRecorder()
	h.ServeHTTP(lw, loginReq)
	cookie := lw.Result().Cookies()[0]

	release := make(chan struct{})
	job, err := startTask("dns", "starting", func(update func(string)) (any, error) {
		update("working")
		<-release
		return map[string]string{"Chain": "/var/lib/navie/certs/dns-a.org/fullchain.pem"}, nil
	})
	if err != nil || !job.Running {
		t.Fatalf("startTask failed: %+v %v", job, err)
	}
	// Concurrent task must be rejected with errTaskBusy.
	if _, err := startTask("install", "dup", func(func(string)) (any, error) { return nil, nil }); !errors.Is(err, errTaskBusy) {
		t.Fatalf("expected errTaskBusy, got %v", err)
	}
	// /api/state must still respond immediately with 200 while task is running.
	req := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/state", nil)
	req.Header.Set("X-Navie", "1")
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"running":true`) {
		t.Fatalf("state blocked or missing task: %d %s", w.Code, w.Body.String())
	}

	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st := getTask(); st != nil && st.Done {
			if st.Error != "" || st.Result == nil {
				t.Fatalf("unexpected finished task: %+v", st)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("task did not finish in time")
}

func TestGCUnusedDirs(t *testing.T) {
	fixture(t)
	oldTime := time.Now().Add(-30 * time.Minute)
	activeSite := strings.Repeat("a", 48)
	staleSite := strings.Repeat("b", 48)
	recentSite := strings.Repeat("c", 48)
	for _, id := range []string{activeSite, staleSite, recentSite} {
		_ = os.MkdirAll(filepath.Join("public", id), 0750)
	}
	_ = os.Chtimes(filepath.Join("public", staleSite), oldTime, oldTime)
	gcPublic(activeSite)
	if !exists(filepath.Join("public", activeSite)) || !exists(filepath.Join("public", recentSite)) || exists(filepath.Join("public", staleSite)) {
		t.Fatal("gcPublic did not clean expected directories")
	}

	activeCert := strings.Repeat("d", 48)
	staleCert := strings.Repeat("e", 48)
	dnsDir := "dns-app.example.org"
	for _, id := range []string{activeCert, staleCert, dnsDir} {
		_ = os.MkdirAll(filepath.Join("certs", id), 0750)
	}
	_ = os.Chtimes(filepath.Join("certs", staleCert), oldTime, oldTime)
	_ = os.Chtimes(filepath.Join("certs", dnsDir), oldTime, oldTime)
	gcCerts(Config{Domain: "app.example.org", Chain: "/var/lib/navie/certs/" + activeCert + "/fullchain.pem"})
	if !exists(filepath.Join("certs", activeCert)) || !exists(filepath.Join("certs", dnsDir)) || exists(filepath.Join("certs", staleCert)) {
		t.Fatal("gcCerts did not clean expected directories")
	}
}

func TestZip(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, name := range []string{"index.html", "../index.html", "a/../../index.html", ".env", "sub/index.html"} {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		p, _ := w.Create(name)
		p.Write([]byte("test"))
		w.Close()
		id, e := unpack(&b)
		if (name == "index.html") != (e == nil) {
			t.Errorf("%s %s %v", name, id, e)
		}
	}
}

func TestUploadHTMLSite(t *testing.T) {
	fixture(t)
	local = true
	pw, _ := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	set("admin", string(pw))

	// Valid HTML with UTF-8 BOM and Chinese content.
	bomHTML := "\xef\xbb\xbf<!doctype html><html><body><h1>测试主页</h1></body></html>"
	id, err := unpackSite(strings.NewReader(bomHTML), "html")
	if err != nil {
		t.Fatalf("valid html rejected: %v", err)
	}
	saved, err := os.ReadFile("public/" + id + "/index.html")
	if err != nil || string(saved) != bomHTML {
		t.Fatalf("saved html mismatch: %v %q", err, string(saved))
	}

	// Invalid inputs must be rejected.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"empty", "   \n\t "},
		{"plain-text", "hello without tags"},
		{"nul-bytes", "<html>\x00</html>"},
		{"invalid-utf8", "<html>\xff\xfe</html>"},
		{"zip-magic", "PK\x03\x04<html></html>"},
		{"elf-magic", "\x7fELF<html></html>"},
	} {
		if _, err := unpackSite(strings.NewReader(tc.body), "html"); err == nil {
			t.Errorf("expected %s rejected", tc.name)
		}
	}

	// Verify HTTP endpoint /api/bundle?type=html end-to-end.
	h := routes()
	lreq := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/login", strings.NewReader(`{"Username":"admin","Password":"test-password"}`))
	lreq.Header.Set("X-Navie", "1")
	lw := httptest.NewRecorder()
	h.ServeHTTP(lw, lreq)
	cookie := lw.Result().Cookies()[0]

	req := httptest.NewRequest("POST", "http://127.0.0.1:7891/api/bundle?type=html", strings.NewReader("<!doctype html><h1>OK</h1>"))
	req.Header.Set("X-Navie", "1")
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("bundle?type=html failed: %d %s", w.Code, w.Body.String())
	}
	var bundleID string
	if err := json.Unmarshal(w.Body.Bytes(), &bundleID); err != nil || !match("[a-f0-9]{48}", bundleID) {
		t.Fatalf("bad bundle id: %s", w.Body.String())
	}
	if !exists("public/" + bundleID + "/index.html") {
		t.Fatal("index.html not created")
	}
}

func TestCore(t *testing.T) {
	if !tagOK("v2.11.7-naive2") || tagOK("v2.3.1-naive;exit") {
		t.Fatal("tag")
	}
	if _, e := arch([]byte("fake")); e == nil {
		t.Fatal("accepted invalid binary")
	}
	args := buildCoreArgs("v2.11.7", "0123456789abcdef0123456789abcdef01234567", "/tmp/caddy")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "github.com/caddyserver/forwardproxy@caddy2=github.com/klzgrad/forwardproxy@0123456789abcdef0123456789abcdef01234567") {
		t.Fatalf("unexpected buildCoreArgs: %s", joined)
	}
	rel := Release{
		Tag: "v2.11.7-naive2",
		Assets: []struct {
			Name, Digest string
			URL          string `json:"browser_download_url"`
		}{
			{Name: "caddy-forwardproxy-naive.tar.xz", URL: "https://example/amd64"},
		},
	}
	if name, _, _, ok := selectAsset(rel, "amd64"); !ok || name != "caddy-forwardproxy-naive.tar.xz" {
		t.Fatalf("amd64 should select generic tarball: %v %s", ok, name)
	}
	if _, _, _, ok := selectAsset(rel, "arm64"); ok {
		t.Fatal("arm64 must not select generic amd64 tarball")
	}
}

func TestConcurrentCredentialUpdates(t *testing.T) {
	fixture(t)
	local = true
	if err := resetAdminCLI("admin", []byte("initial-password-123")); err != nil {
		t.Fatal(err)
	}
	h := routes()

	post := func(op, body, ip string, cookie *http.Cookie) *httptest.ResponseRecorder {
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

	loginAs := func(user, pwd, ip string) *http.Cookie {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"Username": user, "Password": pwd})
		w := post("login", string(b), ip, nil)
		if w.Code != 200 || len(w.Result().Cookies()) != 1 {
			t.Fatalf("login(%q) failed: %d %s", user, w.Code, w.Body.String())
		}
		return w.Result().Cookies()[0]
	}

	// 1) Two concurrent sessions both verify the same initial password and race to commit different passwords.
	cA := loginAs("admin", "initial-password-123", "192.0.2.50")
	cB := loginAs("admin", "initial-password-123", "192.0.2.51")

	var barrierWG sync.WaitGroup
	barrierWG.Add(2)
	release := make(chan struct{})
	beforeCredentialsCommit = func() {
		barrierWG.Done()
		<-release
	}
	defer func() { beforeCredentialsCommit = nil }()

	type result struct {
		name string
		pwd  string
		rec  *httptest.ResponseRecorder
	}
	results := make(chan result, 2)
	go func() {
		results <- result{"A", "concurrent-pass-AAA1", post("credentials", `{"Current":"initial-password-123","Next":"concurrent-pass-AAA1"}`, "192.0.2.50", cA)}
	}()
	go func() {
		results <- result{"B", "concurrent-pass-BBB2", post("credentials", `{"Current":"initial-password-123","Next":"concurrent-pass-BBB2"}`, "192.0.2.51", cB)}
	}()

	// Wait until BOTH requests have read the same snapshot and finished bcrypt before releasing commits.
	barrierWG.Wait()
	close(release)

	r1, r2 := <-results, <-results
	beforeCredentialsCommit = nil

	var winner, loser result
	switch {
	case r1.rec.Code == 200 && r2.rec.Code == 409:
		winner, loser = r1, r2
	case r2.rec.Code == 200 && r1.rec.Code == 409:
		winner, loser = r2, r1
	default:
		t.Fatalf("expected exactly one 200 and one 409, got %s=%d(%s) %s=%d(%s)",
			r1.name, r1.rec.Code, r1.rec.Body.String(),
			r2.name, r2.rec.Code, r2.rec.Body.String())
	}

	// Conflicting request must NOT issue any cookie.
	if len(loser.rec.Result().Cookies()) != 0 {
		t.Fatalf("loser %s must not receive session cookie", loser.name)
	}
	// Winner's rotated cookie must remain valid (not revoked by the conflicting request).
	winCookie := winner.rec.Result().Cookies()[0]
	if w := post("state", "", "192.0.2.50", winCookie); w.Code != 200 {
		t.Fatalf("winner session was unexpectedly revoked: %d %s", w.Code, w.Body.String())
	}
	// Winner password logs in; loser password and initial password both fail.
	_ = loginAs("admin", winner.pwd, "192.0.2.52")
	for _, badPwd := range []string{loser.pwd, "initial-password-123"} {
		b, _ := json.Marshal(map[string]string{"Username": "admin", "Password": badPwd})
		if w := post("login", string(b), "192.0.2.53", nil); w.Code != 400 {
			t.Fatalf("expected non-winning password %q rejected, got %d", badPwd, w.Code)
		}
	}

	// 2) Concurrent username change vs password change share the same credential version.
	cU := loginAs("admin", winner.pwd, "192.0.2.54")
	cP := loginAs("admin", winner.pwd, "192.0.2.55")
	var wg2 sync.WaitGroup
	wg2.Add(2)
	rel2 := make(chan struct{})
	beforeCredentialsCommit = func() {
		wg2.Done()
		<-rel2
	}
	res2 := make(chan result, 2)
	go func() {
		b, _ := json.Marshal(map[string]string{"Current": winner.pwd, "Username": "ops_shared_ver"})
		res2 <- result{"user", winner.pwd, post("credentials", string(b), "192.0.2.54", cU)}
	}()
	go func() {
		b, _ := json.Marshal(map[string]string{"Current": winner.pwd, "Next": "shared-ver-new-pass9"})
		res2 <- result{"pass", "shared-ver-new-pass9", post("credentials", string(b), "192.0.2.55", cP)}
	}()
	wg2.Wait()
	close(rel2)
	u1, u2 := <-res2, <-res2
	beforeCredentialsCommit = nil
	if !((u1.rec.Code == 200 && u2.rec.Code == 409) || (u2.rec.Code == 200 && u1.rec.Code == 409)) {
		t.Fatalf("expected shared-version 200/409 conflict, got %s=%d %s=%d", u1.name, u1.rec.Code, u2.name, u2.rec.Code)
	}
	w2Win := u1
	if u2.rec.Code == 200 {
		w2Win = u2
	}
	curUser := "admin"
	curPwd := winner.pwd
	if w2Win.name == "user" {
		curUser = "ops_shared_ver"
	} else {
		curPwd = w2Win.pwd
	}
	if w := post("state", "", "192.0.2.54", w2Win.rec.Result().Cookies()[0]); w.Code != 200 {
		t.Fatalf("shared-version winner session revoked: %d", w.Code)
	}
	_ = loginAs(curUser, curPwd, "192.0.2.56")

	// 3) Sequential username-only, password-only, and combined updates.
	cSeq := loginAs(curUser, curPwd, "192.0.2.57")
	bOnlyUser, _ := json.Marshal(map[string]string{"Current": curPwd, "Username": "seq_user_1"})
	wOnlyUser := post("credentials", string(bOnlyUser), "192.0.2.57", cSeq)
	if wOnlyUser.Code != 200 {
		t.Fatalf("username-only failed: %d %s", wOnlyUser.Code, wOnlyUser.Body.String())
	}
	cSeq = wOnlyUser.Result().Cookies()[0]
	_ = loginAs("seq_user_1", curPwd, "192.0.2.58")

	bOnlyPwd, _ := json.Marshal(map[string]string{"Current": curPwd, "Next": "seq-only-password-12"})
	wOnlyPwd := post("credentials", string(bOnlyPwd), "192.0.2.57", cSeq)
	if wOnlyPwd.Code != 200 {
		t.Fatalf("password-only failed: %d %s", wOnlyPwd.Code, wOnlyPwd.Body.String())
	}
	cSeq = wOnlyPwd.Result().Cookies()[0]
	_ = loginAs("seq_user_1", "seq-only-password-12", "192.0.2.59")

	bBoth, _ := json.Marshal(map[string]string{"Current": "seq-only-password-12", "Username": "seq_user_2", "Next": "seq-both-password-34"})
	wBoth := post("credentials", string(bBoth), "192.0.2.57", cSeq)
	if wBoth.Code != 200 {
		t.Fatalf("combined update failed: %d %s", wBoth.Code, wBoth.Body.String())
	}
	_ = loginAs("seq_user_2", "seq-both-password-34", "192.0.2.60")
}

func TestPasswordWhitespaceParityWebAndCLI(t *testing.T) {
	fixture(t)
	local = true
	h := routes()

	post := func(op, body, ip string, cookie *http.Cookie) *httptest.ResponseRecorder {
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

	cases := []struct {
		name      string
		pwd       string
		wantValid bool
	}{
		{"leading-space-12", " 12345678901", true},
		{"trailing-space-12", "12345678901 ", true},
		{"both-spaces", "  secret pass  ", true},
		{"internal-spaces", "correct horse battery", true},
		{"plain-12-boundary", "plain12bytes", true},
		{"plain-72-boundary", strings.Repeat("p", 72), true},
		{"utf8-24-hanzi-72-bytes", strings.Repeat("测", 24), true},
		{"utf8-25-hanzi-75-bytes", strings.Repeat("测", 25), false},
		{"too-short-11-with-space", " 1234567890", false},
		{"too-short-11-plain", "12345678901", false},
		{"too-long-73-with-space", " " + strings.Repeat("a", 72), false},
		{"embedded-newline", "valid\npassword12", false},
	}

	for idx, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ipBase := "192.0.2." + strconv.Itoa(100+idx)
			// 1) Test CLI entry (with trailing newline simulating piped stdin).
			seed := "seed-password-1234"
			if err := resetAdminCLI("admin", []byte(seed+"\n")); err != nil {
				t.Fatal(err)
			}
			cliErr := resetAdminCLI("admin", []byte(tc.pwd+"\r\n"))
			if (cliErr == nil) != tc.wantValid {
				t.Fatalf("CLI valid=%v want=%v (err=%v)", cliErr == nil, tc.wantValid, cliErr)
			}
			if tc.wantValid {
				b, _ := json.Marshal(map[string]string{"Username": "admin", "Password": tc.pwd})
				if w := post("login", string(b), ipBase, nil); w.Code != 200 {
					t.Fatalf("CLI password login failed: %d %s", w.Code, w.Body.String())
				}
				if trimmed := strings.TrimSpace(tc.pwd); trimmed != tc.pwd {
					bt, _ := json.Marshal(map[string]string{"Username": "admin", "Password": trimmed})
					if w := post("login", string(bt), ipBase, nil); w.Code != 400 {
						t.Fatalf("trimmed password should not match spaced password: %d", w.Code)
					}
				}
			}

			// 2) Test Web API entry from clean seed and confirm exact parity with CLI.
			if err := resetAdminCLI("admin", []byte(seed)); err != nil {
				t.Fatal(err)
			}
			bLogin, _ := json.Marshal(map[string]string{"Username": "admin", "Password": seed})
			lw := post("login", string(bLogin), ipBase, nil)
			if lw.Code != 200 {
				t.Fatalf("seed login failed: %d", lw.Code)
			}
			cookie := lw.Result().Cookies()[0]
			bCred, _ := json.Marshal(map[string]string{"Current": seed, "Next": tc.pwd})
			cw := post("credentials", string(bCred), ipBase, cookie)
			webValid := cw.Code == 200
			if webValid != tc.wantValid {
				t.Fatalf("Web valid=%v want=%v (%d %s)", webValid, tc.wantValid, cw.Code, cw.Body.String())
			}
			if (cliErr == nil) != webValid {
				t.Fatalf("CLI vs Web mismatch for %q: cli=%v web=%v", tc.name, cliErr == nil, webValid)
			}
			if tc.wantValid {
				b, _ := json.Marshal(map[string]string{"Username": "admin", "Password": tc.pwd})
				if w := post("login", string(b), ipBase, nil); w.Code != 200 {
					t.Fatalf("Web password login failed: %d %s", w.Code, w.Body.String())
				}
			}
		})
	}
}

func TestLoginConcurrentWithCredentialChange(t *testing.T) {
	fixture(t)
	local = true
	if err := resetAdminCLI("admin", []byte("initial-password-123")); err != nil {
		t.Fatal(err)
	}
	h := routes()

	post := func(op, body, ip string, cookie *http.Cookie) *httptest.ResponseRecorder {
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

	loginAs := func(user, pwd, ip string) *http.Cookie {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"Username": user, "Password": pwd})
		w := post("login", string(b), ip, nil)
		if w.Code != 200 || len(w.Result().Cookies()) != 1 {
			t.Fatalf("login(%q) failed: %d %s", user, w.Code, w.Body.String())
		}
		return w.Result().Cookies()[0]
	}

	// Order 1: Old login completes FIRST, then another session changes password -> old login session becomes invalid.
	oldLoginCookie := loginAs("admin", "initial-password-123", "192.0.2.70")
	adminCookie := loginAs("admin", "initial-password-123", "192.0.2.71")

	wChange1 := post("credentials", `{"Current":"initial-password-123","Next":"new-password-orderA-1"}`, "192.0.2.71", adminCookie)
	if wChange1.Code != 200 || len(wChange1.Result().Cookies()) != 1 {
		t.Fatalf("order 1 password change failed: %d %s", wChange1.Code, wChange1.Body.String())
	}
	rotatedCookie1 := wChange1.Result().Cookies()[0]
	if w := post("state", "", "192.0.2.70", oldLoginCookie); w.Code != 401 {
		t.Fatalf("earlier login session must be invalidated after password change, got %d", w.Code)
	}
	if w := post("state", "", "192.0.2.71", rotatedCookie1); w.Code != 200 {
		t.Fatalf("rotated session from password change must work, got %d", w.Code)
	}
	_ = loginAs("admin", "new-password-orderA-1", "192.0.2.72")

	// Order 2: Old login starts BEFORE password change (passes bcrypt on old hash),
	// pauses right before session issuance while password change commits, then resumes -> MUST be rejected.
	paused := make(chan struct{})
	resume := make(chan struct{})
	beforeLoginIssue = func() {
		close(paused)
		<-resume
	}
	staleLoginDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		staleLoginDone <- post("login", `{"Username":"admin","Password":"new-password-orderA-1"}`, "192.0.2.73", nil)
	}()

	<-paused // Guaranteed: stale login read old snapshot and passed bcrypt against old hash.
	beforeLoginIssue = nil

	wChange2 := post("credentials", `{"Current":"new-password-orderA-1","Next":"new-password-orderB-2"}`, "192.0.2.71", rotatedCookie1)
	if wChange2.Code != 200 || len(wChange2.Result().Cookies()) != 1 {
		close(resume)
		t.Fatalf("order 2 password change failed: %d %s", wChange2.Code, wChange2.Body.String())
	}
	rotatedCookie2 := wChange2.Result().Cookies()[0]
	close(resume)

	wStale := <-staleLoginDone
	if wStale.Code != 409 {
		t.Fatalf("stale in-flight login must fail with 409 after password change, got %d %s", wStale.Code, wStale.Body.String())
	}
	if len(wStale.Result().Cookies()) != 0 {
		t.Fatalf("stale in-flight login must NOT issue any session cookie: %+v", wStale.Result().Cookies())
	}
	// Winning password change session and fresh login with new password both work.
	if w := post("state", "", "192.0.2.71", rotatedCookie2); w.Code != 200 {
		t.Fatalf("winning password change session must remain valid: %d", w.Code)
	}
	freshNewCookie := loginAs("admin", "new-password-orderB-2", "192.0.2.74")
	if w := post("state", "", "192.0.2.74", freshNewCookie); w.Code != 200 {
		t.Fatalf("fresh login with new password failed state check: %d", w.Code)
	}

	// Order 3: In-flight login without 2FA vs concurrent 2FA activation -> MUST be rejected (cannot bypass new 2FA).
	paused3 := make(chan struct{})
	resume3 := make(chan struct{})
	beforeLoginIssue = func() {
		close(paused3)
		<-resume3
	}
	pre2FALoginDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		pre2FALoginDone <- post("login", `{"Username":"admin","Password":"new-password-orderB-2"}`, "192.0.2.75", nil)
	}()
	<-paused3
	beforeLoginIssue = nil

	sw := post("totp/setup", "{}", "192.0.2.71", rotatedCookie2)
	if sw.Code != 200 {
		close(resume3)
		t.Fatalf("totp/setup failed: %d %s", sw.Code, sw.Body.String())
	}
	var setup struct{ Secret string }
	_ = json.Unmarshal(sw.Body.Bytes(), &setup)
	code, _ := totpCodeAt(setup.Secret, time.Now().Unix()/30)
	ew := post("totp/enable", `{"Code":"`+code+`"}`, "192.0.2.71", rotatedCookie2)
	if ew.Code != 200 || len(ew.Result().Cookies()) != 1 {
		close(resume3)
		t.Fatalf("totp/enable failed or missed session rotation: %d %s", ew.Code, ew.Body.String())
	}
	close(resume3)

	wPre2FA := <-pre2FALoginDone
	if wPre2FA.Code != 409 || len(wPre2FA.Result().Cookies()) != 0 {
		t.Fatalf("pre-2FA in-flight login must fail with 409 and no cookie, got %d cookies=%d", wPre2FA.Code, len(wPre2FA.Result().Cookies()))
	}
	// Sibling pre-2FA session must also be immediately invalidated while activating browser's rotated cookie stays valid.
	if w := post("state", "", "192.0.2.74", freshNewCookie); w.Code != 401 {
		t.Fatalf("sibling pre-2FA session must be revoked (401), got %d", w.Code)
	}
	if w := post("state", "", "192.0.2.71", ew.Result().Cookies()[0]); w.Code != 200 {
		t.Fatalf("rotated cookie after 2FA activation must stay valid, got %d", w.Code)
	}
}

func TestCompareSemverAndUpdateDecision(t *testing.T) {
	cases := []struct {
		local, remote string
		want          string
	}{
		// Required 4 acceptance pairs (both bare and v-prefixed).
		{"1.6.0", "1.5.0", "newer"},
		{"v1.6.0", "v1.5.0", "newer"},
		{"1.6.0", "1.6.0", "same"},
		{"v1.6.0", "v1.6.0", "same"},
		{"1.6.0", "1.7.0", "upgrade"},
		{"v1.6.0", "v1.7.0", "upgrade"},
		{"1.9.0", "1.10.0", "upgrade"},
		{"v1.9.0", "v1.10.0", "upgrade"},
		// Additional numeric & major/patch edge cases.
		{"v1.10.0", "v1.9.9", "newer"},
		{"v1.9.9", "v2.0.0", "upgrade"},
		{"v2.0.0", "v1.99.99", "newer"},
		{"v1.7.0", "v1.7.1", "upgrade"},
		{"v1.7.10", "v1.7.9", "newer"},
	}
	for _, tc := range cases {
		got, err := updateDecision(tc.local, tc.remote)
		if err != nil {
			t.Fatalf("updateDecision(%q, %q) unexpected error: %v", tc.local, tc.remote, err)
		}
		if got != tc.want {
			t.Fatalf("updateDecision(%q, %q) = %q, want %q", tc.local, tc.remote, got, tc.want)
		}
	}
	for _, bad := range [][2]string{
		{"", "1.6.0"},
		{"1.6", "1.7.0"},
		{"1.6.0", "1.7.0.1"},
		{"v1.6.0-rc1", "v1.7.0"},
		{"v1.-1.0", "v1.7.0"},
		{"abc", "v1.7.0"},
	} {
		if got, err := updateDecision(bad[0], bad[1]); err == nil {
			t.Fatalf("expected error for invalid semver (%q, %q), got %q", bad[0], bad[1], got)
		}
	}
}
