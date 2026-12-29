package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http/httptest"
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
