package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInterruptedSiteChange(t *testing.T) {
	fixture(t)
	if err := os.Mkdir("core", 0750); err != nil {
		t.Fatal(err)
	}
	originalService, originalRunning := service, running
	t.Cleanup(func() { service, running = originalService, originalRunning })
	c, _ := current()
	c.Domain = "proxy.example.org"
	site, err := publish(c)
	if err != nil {
		t.Fatal(err)
	}
	old := render(c, site)
	cfg, _ := json.Marshal(c)
	if err := commitConfig(cfg, nil); err != nil {
		t.Fatal(err)
	}
	c.Title = "Uncommitted site"
	newSite, err := publish(c)
	if err != nil {
		t.Fatal(err)
	}
	next := render(c, newSite)
	record, _ := json.Marshal(pendingApply{Previous: old, NextHash: digest(next), WasRunning: true})
	if err := set("pending_apply", string(record)); err != nil {
		t.Fatal(err)
	}
	if err := atomic(conf, next, 0640); err != nil {
		t.Fatal(err)
	}
	running = func() bool { return true }
	service = func(op string) error { return errors.New("temporarily unavailable") }
	if err := expire(); err == nil {
		t.Fatal("failed reload must leave recovery pending")
	}
	j, err := readApplyJournal()
	if err != nil || j == nil {
		t.Fatal("lost pending rollback", err)
	}
	var loaded []byte
	service = func(op string) error {
		if op != "reload-or-restart" {
			t.Fatalf("unexpected %s", op)
		}
		loaded, err = os.ReadFile(conf)
		return err
	}
	if err := expire(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded, old) {
		t.Fatal("runtime did not load committed site")
	}
	if j, err := readApplyJournal(); err != nil || j != nil {
		t.Fatal("rollback not acknowledged", err)
	}

	// Interrupted apply whose Previous Caddyfile contains an account that expired
	// during downtime MUST strip that expired account before reload-or-restart!
	cExp := c
	cExp.Title = "林间工作室"
	cExp.Accounts = []Account{{ID: "exp1", Name: "expired_during_crash", Password: "expired-password-123", Enabled: true}}
	siteExp, err := publish(cExp)
	if err != nil {
		t.Fatal(err)
	}
	prevWithExp := render(cExp, siteExp)
	cExp.Accounts[0].Expires = time.Now().Add(-time.Minute).Format(time.RFC3339)
	rawExp, _ := json.Marshal(cExp)
	if err := commitConfig(rawExp, nil); err != nil {
		t.Fatal(err)
	}
	recExp, _ := json.Marshal(pendingApply{Previous: prevWithExp, NextHash: digest(next), WasRunning: true})
	if err := set("pending_apply", string(recExp)); err != nil {
		t.Fatal(err)
	}
	if err := atomic(conf, next, 0640); err != nil {
		t.Fatal(err)
	}
	var opsExp []string
	loaded = nil
	service = func(op string) error {
		opsExp = append(opsExp, op)
		if op == "reload-or-restart" {
			loaded, err = os.ReadFile(conf)
			return err
		}
		return nil
	}
	if _, err := recoverApply(false); err != nil {
		t.Fatalf("recoverApply(false) with expired account failed: %v", err)
	}
	if strings.Join(opsExp, ",") != "start-check,reload-or-restart" {
		t.Fatalf("expected start-check then reload-or-restart, got %v", opsExp)
	}
	if strings.Contains(string(loaded), "expired_during_crash") {
		t.Fatalf("recoverApply revived expired account on reload:\n%s", string(loaded))
	}

	// Also reconcile an older installation with no journal and identical accounts.
	if err := commitConfig(cfg, nil); err != nil {
		t.Fatal(err)
	}
	if err := atomic(conf, next, 0640); err != nil {
		t.Fatal(err)
	}
	service = func(string) error { return nil }
	if err := syncCoreBeforeStart(true); err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(conf)
	if err != nil || bytes.Equal(file, next) {
		t.Fatal("uncommitted legacy template survived pre-start", err)
	}
}

func TestPreStartSyncDoesNotLeaveStaleReloadPending(t *testing.T) {
	fixture(t)
	if err := os.Mkdir("core", 0750); err != nil {
		t.Fatal(err)
	}
	origService, origRunning := service, running
	t.Cleanup(func() { service, running = origService, origRunning })

	c, _ := current()
	c.Domain = "proxy.example.org"
	c.Accounts = []Account{{ID: "p1", Name: "alice", Password: "alice-password-1234", Enabled: true}}
	site, err := publish(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomic(conf, render(c, site), 0640); err != nil {
		t.Fatal(err)
	}
	c.Accounts[0].Expires = time.Now().Add(-time.Minute).Format(time.RFC3339)
	raw, _ := json.Marshal(c)
	if err := commitConfig(raw, nil); err != nil {
		t.Fatal(err)
	}
	// Seed a stale reload_pending flag too.
	if err := set("reload_pending", "1"); err != nil {
		t.Fatal(err)
	}

	var ops []string
	running = func() bool { return false }
	service = func(op string) error { ops = append(ops, op); return nil }

	// Pre-start sync (panel sync-core / navie-sync.service) updates Caddyfile BEFORE caddy starts
	// and MUST NOT leave reload_pending=1 behind.
	if err := syncCoreBeforeStart(true); err != nil {
		t.Fatalf("syncCoreBeforeStart(true) failed: %v", err)
	}
	if strings.Join(ops, ",") != "start-check" {
		t.Fatalf("expected only start-check, got %v", ops)
	}
	if p, _ := get("reload_pending"); p != "" {
		t.Fatalf("pre-start sync left stale reload_pending=%q", p)
	}

	// Once caddy starts fresh from disk, the next expire() tick MUST be a no-op (zero spurious reloads).
	running = func() bool { return true }
	ops = nil
	if err := expire(); err != nil {
		t.Fatalf("expire after fresh start failed: %v", err)
	}
	if len(ops) != 0 {
		t.Fatalf("unexpected spurious reload after pre-start sync: %v", ops)
	}

	// Verify failed expire() rollback clears reload_pending when it wasn't previously pending.
	c.Accounts = []Account{{ID: "p2", Name: "bob", Password: "bob-password-12345", Enabled: true}}
	site2, _ := publish(c)
	_ = atomic(conf, render(c, site2), 0640)
	c.Accounts[0].Expires = time.Now().Add(-time.Minute).Format(time.RFC3339)
	raw, _ = json.Marshal(c)
	_ = commitConfig(raw, nil)
	service = func(op string) error {
		if op == "reload" {
			return errors.New("transient reload failure")
		}
		return nil
	}
	if err := expire(); err == nil {
		t.Fatal("expected reload failure")
	}
	if p, _ := get("reload_pending"); p != "" {
		t.Fatalf("failed expire() that rolled back prev left stale reload_pending=%q", p)
	}
}

func TestRecoverApplyLockOrderingPreventsStagedLaunch(t *testing.T) {
	fixture(t)
	if err := os.Mkdir("core", 0750); err != nil {
		t.Fatal(err)
	}
	origService, origRunning := service, running
	t.Cleanup(func() { service, running = origService, origRunning })
	running = func() bool { return false }
	service = func(string) error { return nil }

	c, _ := current()
	c.Domain = "proxy.example.org"
	site, err := publish(c)
	if err != nil {
		t.Fatal(err)
	}
	prev := render(c, site)
	raw, _ := json.Marshal(c)
	if err := commitConfig(raw, nil); err != nil {
		t.Fatal(err)
	}
	cNext := c
	cNext.Title = "Crashed Uncommitted"
	nextSite, err := publish(cNext)
	if err != nil {
		t.Fatal(err)
	}
	next := render(cNext, nextSite)
	rec, _ := json.Marshal(pendingApply{Previous: prev, NextHash: digest(next), WasRunning: false})
	if err := set("pending_apply", string(rec)); err != nil {
		t.Fatal(err)
	}
	if err := atomic(conf, next, 0640); err != nil {
		t.Fatal(err)
	}

	// Hold core/.sync-lease (simulating navie-sync.service already inside syncCoreCaddyfile)
	// and launch recoverApply(false) concurrently. recoverApply(false) MUST wait for core/.sync-lease
	// instead of grabbing core/.apply-lock early while conf still contains uncommitted next!
	syncLease, err := tryFileLease(syncLockFile)
	if err != nil || syncLease == nil {
		t.Fatalf("failed acquiring sync lease: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, rErr := recoverApply(false)
		done <- rErr
	}()
	time.Sleep(80 * time.Millisecond)

	// While syncLease is held, recoverApply(true) MUST acquire core/.apply-lock (NOT see it held by recoverApply(false))
	// and MUST roll back next -> prev rather than returning useStaged=true!
	staged, err := recoverApply(true)
	syncLease.Close()
	if err != nil || staged {
		t.Fatalf("pre-start recovery returned staged=%v err=%v; uncommitted next must NEVER be launched", staged, err)
	}
	got, _ := os.ReadFile(conf)
	if !bytes.Equal(got, prev) {
		t.Fatalf("conf was not restored to committed prev")
	}
	if rErr := <-done; rErr != nil {
		t.Fatalf("waiting recoverApply(false) failed: %v", rErr)
	}
}

func TestRepeatStartRetriesReload(t *testing.T) {
	fixture(t)
	if err := os.Mkdir("core", 0750); err != nil {
		t.Fatal(err)
	}
	c, _ := current()
	c.Domain = "proxy.example.org"
	c.Accounts = []Account{{ID: "1", Name: "test", Password: "test-password-1", Enabled: true}}
	site, err := publish(c)
	if err != nil {
		t.Fatal(err)
	}
	loaded := render(c, site)
	if err := atomic(conf, loaded, 0640); err != nil {
		t.Fatal(err)
	}
	c.Accounts[0].Expires = time.Now().Add(-time.Hour).Format(time.RFC3339)
	raw, _ := json.Marshal(c)
	if err := commitConfig(raw, nil); err != nil {
		t.Fatal(err)
	}
	originalService, originalRunning := service, running
	t.Cleanup(func() { service, running = originalService, originalRunning })
	running = func() bool { return true }
	service = func(op string) error {
		if op == "start-check" {
			return nil
		}
		if op != "reload-or-restart" {
			t.Fatalf("unexpected %s", op)
		}
		return errors.New("reload failed")
	}
	if err := startCore("start"); err == nil {
		t.Fatal("expected start failure")
	}
	service = func(op string) error {
		if op != "reload" {
			t.Fatalf("unexpected retry %s", op)
		}
		loaded, err = os.ReadFile(conf)
		return err
	}
	if err := expire(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(loaded), "basic_auth test ") {
		t.Fatal("runtime retains expired credentials")
	}
}

func TestConcurrentFirstSubscription(t *testing.T) {
	fixture(t)
	cfg, _ := current()
	cfg.Accounts = []Account{{ID: "test", Name: "test", Enabled: true, Password: "test-password-1"}}
	raw, _ := json.Marshal(cfg)
	if err := commitConfig(raw, nil); err != nil {
		t.Fatal(err)
	}
	type result struct {
		path string
		err  error
	}
	out := make(chan result, 16)
	start := make(chan struct{})
	for range cap(out) {
		go func() { <-start; path, err := subscriptionPath("test", false); out <- result{path, err} }()
	}
	close(start)
	paths := map[string]bool{}
	for range cap(out) {
		r := <-out
		if r.err != nil {
			t.Error(r.err)
		}
		paths[r.path] = true
	}
	if len(paths) != 1 {
		t.Fatal("first exports returned different tokens")
	}
	for path := range paths {
		for _, suffix := range []string{"", ".json"} {
			w := httptest.NewRecorder()
			serveSubscription(w, httptest.NewRequest("GET", "https://panel.example.org"+path+suffix, nil))
			if w.Code != 200 {
				t.Fatalf("first subscription %q returned %d", suffix, w.Code)
			}
		}
		next, err := subscriptionPath("test", true)
		if err != nil || next == path {
			t.Fatal("explicit rotation failed", err)
		}
	}
}

// Run with a Naive-capable sing-box binary for the client compatibility check.
func TestSingboxClientCheck(t *testing.T) {
	bin := os.Getenv("NAVIE_TEST_SINGBOX")
	if bin == "" {
		t.Skip("NAVIE_TEST_SINGBOX not set")
	}
	a := Account{Name: "user", Password: "test-password-1"}
	c := Config{Domain: "proxy.example.org", Port: 443, QUIC: true}
	for _, proto := range []string{"https", "quic"} {
		for _, tun := range []bool{false, true} {
			payload, err := singboxProfileJSON(c, a, proto, tun)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "profile.json")
			if err := os.WriteFile(path, payload, 0600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(bin, "check", "-c", path).CombinedOutput(); err != nil {
				t.Fatalf("%s tun=%v: %s: %v", proto, tun, out, err)
			}
		}
	}
}
