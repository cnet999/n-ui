package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestApplyRollback(t *testing.T) {
	fixture(t)
	origService, origRunning, origHealth, origVerify := service, running, health, verify
	defer func() { service, running, health, verify = origService, origRunning, origHealth, origVerify }()
	if e := os.Mkdir("core", 0750); e != nil {
		t.Fatal(e)
	}
	if e := atomic("core/caddy", []byte("fixture"), 0750); e != nil {
		t.Fatal(e)
	}
	c := current()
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
	service = func(s string) error { actions = append(actions, s); return nil }
	health = func(Config) error { return errors.New("health failure") }
	verify = func(c Config) error {
		if c.Title != "old" {
			t.Fatal("wrong recovery target")
		}
		return nil
	}
	c.Title = "next"
	if e := apply(c); e == nil || !strings.Contains(e.Error(), "已恢复") {
		t.Fatalf("rollback: %v", e)
	}
	d, _ := os.ReadFile(conf)
	if string(d) != "old" || current().Title != "old" || strings.Join(actions, ",") != "start-check,reload,reload-or-restart" {
		t.Fatal(actions, string(d))
	}
	health = func(Config) error { return nil }
	if e := apply(c); e != nil || current().Title != "next" {
		t.Fatal(e)
	}
}

func fixture(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	if e := openDB(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { db.Close() })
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
	c := current()
	c.Domain = "app.example.org"
	c.Accounts = []Account{{Name: "a", Password: "hidden-password", Enabled: true}}
	b, _ := json.Marshal(c)
	set("config", string(b))
	call("state", "", 401)
	call("login", "{}", 400)
	call("login", `{"Password":"test-password"}`, 200)
	call("state", "", 200)
	call("export?name=a", "", 200)
	call("apply", "{}", 400)
	call("logout", "", 200)
	call("state", "", 401)
	req := httptest.NewRequest("GET", "http://127.0.0.1:7891/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "assets/") {
		t.Fatal("missing embedded UI")
	}
}
func TestAccess(t *testing.T) {
	fixture(t)
	c := current()
	c.Domain = "app.example.org"
	c.Accounts = []Account{{"a", "password-12345", "", true}, {"b", "password-56789", time.Now().Add(-time.Minute).Format(time.RFC3339), true}}
	if e := validate(c); e != nil {
		t.Fatal(e)
	}
	s := string(render(c, "site"))
	if strings.Count(s, "basic_auth") != 1 || !strings.Contains(s, "basic_auth a") {
		t.Fatal(s)
	}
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
	c.Upstream = "http://127.0.0.1:8080"
	if validate(c) != nil {
		t.Fatal("valid backend")
	}
	c.Upstream = "http://localhost:7891"
	if validate(c) == nil {
		t.Fatal("panel exposed")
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
func TestCore(t *testing.T) {
	if !tagOK("v2.11.7-naive2") || tagOK("v2.3.1-naive;exit") {
		t.Fatal("tag")
	}
	if _, e := arch([]byte("fake")); e == nil {
		t.Fatal("accepted invalid binary")
	}
}
