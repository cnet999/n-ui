package main

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	_ "github.com/ncruces/go-sqlite3/driver"
	_ "github.com/ncruces/go-sqlite3/embed"
	"golang.org/x/crypto/bcrypt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed dist
var web embed.FS

//go:embed VERSION
var panelVersion string

type sessionRecord struct {
	expires time.Time
	ver     string
}

var db *sql.DB
var started = time.Now()
var lock sync.Mutex
var auth sync.Mutex
var sessions = map[string]sessionRecord{}
var attempts = map[string]*attemptBucket{}
var secAttempts = map[string]*attemptBucket{}
var loginBcryptSem = make(chan struct{}, 4)
var lastMu sync.Mutex
var last string
var taskMu sync.Mutex
var currentJob *TaskStatus
var credMu sync.Mutex
var cachedCredVer string
var beforeCredentialsCommit func()
var beforeLoginIssue func()
var local bool

const defaultAdminUser = "admin"

// Precomputed valid bcrypt hash used as a constant-time fallback so login response
// latency never leaks whether credentials exist or whether username matched.
var dummyBcryptHash = []byte("$2a$12$C6UzMDM.H6dfI/f/IKxGhuOb7yV8gQ4uO9A7k/d5cV1b3x7o1w7yW")

var errEditConflict = errors.New("配置或草稿已变更，请刷新后重新编辑")
var errCredentialConflict = errors.New("管理员凭据已被其他会话修改，请刷新或重新登录后重试")
var errTaskBusy = errors.New("已有后台任务正在执行，请等待完成")

func validAdminUsername(u string) bool {
	return match("[a-zA-Z0-9_.-]{3,32}", u)
}

// trimLineEnding strips only trailing line terminators (\r/\n) from CLI piped stdin
// without altering intentional leading or trailing spaces inside a password.
func trimLineEnding(b []byte) string {
	s := string(b)
	for strings.HasSuffix(s, "\n") || strings.HasSuffix(s, "\r") {
		if strings.HasSuffix(s, "\r\n") {
			s = strings.TrimSuffix(s, "\r\n")
		} else {
			s = s[:len(s)-1]
		}
	}
	return s
}

func validateAdminPassword(p string) error {
	if strings.ContainsAny(p, "\r\n\x00") {
		return errors.New("口令不能包含换行或空字符")
	}
	if len(p) < 12 || len(p) > 72 {
		return errors.New("口令须为 12–72 字节")
	}
	return nil
}

type adminSnapshot struct {
	user         string
	hash         string
	ver          string
	totpEnabled  bool
	totpSecret   string
	totpLastStep int64
}

func loadCredVer() error {
	v, err := get("admin_ver")
	if err != nil {
		return err
	}
	credMu.Lock()
	cachedCredVer = v
	credMu.Unlock()
	return nil
}

func currentCredVer() string {
	if db != nil {
		if v, err := get("admin_ver"); err == nil {
			credMu.Lock()
			cachedCredVer = v
			credMu.Unlock()
			return v
		}
	}
	credMu.Lock()
	v := cachedCredVer
	credMu.Unlock()
	return v
}

func readAdminSnapshotLocked() (adminSnapshot, error) {
	u, _, err := adminUsername()
	if err != nil {
		return adminSnapshot{}, err
	}
	h, err := get("admin")
	if err != nil {
		return adminSnapshot{}, err
	}
	v, err := get("admin_ver")
	if err != nil {
		return adminSnapshot{}, err
	}
	totpSt, err := loadTOTP()
	if err != nil {
		return adminSnapshot{}, err
	}
	return adminSnapshot{
		user:         u,
		hash:         h,
		ver:          v,
		totpEnabled:  totpSt.Enabled,
		totpSecret:   totpSt.Secret,
		totpLastStep: totpSt.LastStep,
	}, nil
}

func readAdminSnapshot() (adminSnapshot, error) {
	credMu.Lock()
	defer credMu.Unlock()
	return readAdminSnapshotLocked()
}

func resetAdminCLI(nextUser string, rawInput []byte) error {
	nextUser = strings.TrimSpace(nextUser)
	if nextUser != "" && !validAdminUsername(nextUser) {
		return errors.New("管理员用户名须为 3–32 位字母、数字、. _ -")
	}
	p := trimLineEnding(rawInput)
	if err := validateAdminPassword(p); err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(p), 12)
	if err != nil {
		return err
	}
	credMu.Lock()
	defer credMu.Unlock()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if nextUser != "" {
		if _, err := tx.Exec("INSERT OR REPLACE INTO kv VALUES('admin_user',?)", nextUser); err != nil {
			return err
		}
	} else {
		var existing string
		err := tx.QueryRow("SELECT v FROM kv WHERE k='admin_user'").Scan(&existing)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		if strings.TrimSpace(existing) == "" {
			if _, err := tx.Exec("INSERT OR REPLACE INTO kv VALUES('admin_user',?)", defaultAdminUser); err != nil {
				return err
			}
		}
	}
	nextVer := token()[:16]
	if _, err := tx.Exec("INSERT OR REPLACE INTO kv VALUES('admin',?)", string(hash)); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT OR REPLACE INTO kv VALUES('admin_ver',?)", nextVer); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	cachedCredVer = nextVer
	if nextUser != "" {
		recordAudit("local-cli", "credentials", true, "终端重置管理员用户名("+nextUser+")与口令")
	} else {
		recordAudit("local-cli", "password", true, "终端重置管理员口令")
	}
	return nil
}

func resetAdminUserCLI(rawUser string) (string, error) {
	u := strings.TrimSpace(rawUser)
	if !validAdminUsername(u) {
		return "", errors.New("管理员用户名须为 3–32 位字母、数字、. _ -")
	}
	credMu.Lock()
	defer credMu.Unlock()
	tx, err := db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	nextVer := token()[:16]
	if _, err := tx.Exec("INSERT OR REPLACE INTO kv VALUES('admin_user',?)", u); err != nil {
		return "", err
	}
	if _, err := tx.Exec("INSERT OR REPLACE INTO kv VALUES('admin_ver',?)", nextVer); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	cachedCredVer = nextVer
	recordAudit("local-cli", "credentials", true, "终端修改管理员用户名为 "+u)
	return u, nil
}

func adminUsername() (string, bool, error) {
	u, err := get("admin_user")
	if err != nil {
		return "", false, err
	}
	u = strings.TrimSpace(u)
	if u == "" {
		return defaultAdminUser, true, nil
	}
	return u, u == defaultAdminUser, nil
}

const (
	maxAttemptBuckets          = 4096
	maxLoginAttemptsPerMin     = 8
	maxSecVerifyFailuresPerMin = 10
)

type attemptBucket struct {
	count    int
	inflight int
	window   time.Time
}

func rateLimitKey(rawIP string) string {
	if addr, err := netip.ParseAddr(strings.TrimSpace(rawIP)); err == nil {
		addr = addr.Unmap()
		if addr.Is6() {
			if p, pErr := addr.Prefix(64); pErr == nil {
				return p.Masked().String() + "/64"
			}
		}
		return addr.String()
	}
	return rawIP
}

func evictAttemptBucketsLocked(m map[string]*attemptBucket, now time.Time) {
	for k, b := range m {
		if b.inflight == 0 && now.Sub(b.window) > time.Minute {
			delete(m, k)
		}
	}
	for len(m) >= maxAttemptBuckets {
		var oldestKey string
		var oldestTime time.Time
		for k, b := range m {
			if b.inflight > 0 {
				continue
			}
			if oldestKey == "" || b.window.Before(oldestTime) {
				oldestKey, oldestTime = k, b.window
			}
		}
		if oldestKey == "" {
			break
		}
		delete(m, oldestKey)
	}
}

func acquireBcryptSlot(r *http.Request) (func(), error) {
	if r == nil {
		loginBcryptSem <- struct{}{}
		return func() { <-loginBcryptSem }, nil
	}
	select {
	case loginBcryptSem <- struct{}{}:
		return func() { <-loginBcryptSem }, nil
	case <-r.Context().Done():
		return nil, errors.New("请求已取消")
	}
}

func checkSecAttempt(key string) error {
	now := time.Now()
	auth.Lock()
	defer auth.Unlock()
	if len(secAttempts) >= maxAttemptBuckets {
		evictAttemptBucketsLocked(secAttempts, now)
	}
	if b := secAttempts[key]; b != nil && now.Sub(b.window) <= time.Minute && b.count >= maxSecVerifyFailuresPerMin {
		return errors.New("验证尝试过多，请稍后重试")
	}
	return nil
}

func recordSecFailure(key string) {
	now := time.Now()
	auth.Lock()
	defer auth.Unlock()
	if len(secAttempts) >= maxAttemptBuckets {
		evictAttemptBucketsLocked(secAttempts, now)
	}
	b := secAttempts[key]
	if b == nil || now.Sub(b.window) > time.Minute {
		b = &attemptBucket{window: now}
		secAttempts[key] = b
	}
	b.count++
}

func clearSecAttempts(key string) {
	auth.Lock()
	delete(secAttempts, key)
	auth.Unlock()
}

type Account struct {
	ID                      string `json:"ID,omitempty"`
	Name, Password, Expires string
	Remark                  string `json:"Remark,omitempty"`
	Enabled                 bool
}

type DomainSite struct {
	Domain      string `json:"Domain"`
	Mode        string `json:"Mode,omitempty"`
	Upstream    string `json:"Upstream,omitempty"`
	Site        string `json:"Site,omitempty"`
	Title       string `json:"Title,omitempty"`
	Description string `json:"Description,omitempty"`
	Bundle      string `json:"Bundle,omitempty"`
}

type Config struct {
	Domain, Mode, Upstream, Site, Title, Description, Bundle, Cert, Chain, Key string
	TLSMin                                                                     string       `json:"TLSMin,omitempty"`
	ExtraDomains                                                               []DomainSite `json:"ExtraDomains,omitempty"`
	Port                                                                       int
	QUIC                                                                       bool
	Accounts                                                                   []Account
}

type TaskStatus struct {
	ID      string `json:"id"`
	Op      string `json:"op"`
	Running bool   `json:"running"`
	Done    bool   `json:"done"`
	Error   string `json:"error,omitempty"`
	Result  any    `json:"result,omitempty"`
	Message string `json:"message,omitempty"`
	Started string `json:"started,omitempty"`
}

func token() string { b := make([]byte, 24); _, _ = rand.Read(b); return hex.EncodeToString(b) }

func get(k string) (string, error) {
	var v string
	err := db.QueryRow("SELECT v FROM kv WHERE k=?", k).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

func set(k, v string) error { _, e := db.Exec("INSERT OR REPLACE INTO kv VALUES(?,?)", k, v); return e }

func current() (Config, error) {
	c := Config{Port: 443, QUIC: true, Mode: "template", Site: "studio", Title: "林间工作室", Description: "记录城市、自然与日常生活。", Cert: "auto", Accounts: []Account{}}
	data, err := get("config")
	if err != nil {
		return c, err
	}
	if data != "" {
		if err := json.Unmarshal([]byte(data), &c); err != nil {
			return c, fmt.Errorf("配置数据损坏：%w", err)
		}
	}
	if c.Accounts == nil {
		c.Accounts = []Account{}
	}
	return c, nil
}

func must(e error) {
	if e != nil {
		log.Fatal(e)
	}
}

func setLast(op string, err error) {
	msg := time.Now().Format("01-02 15:04") + " " + op
	if err != nil {
		msg += " · " + err.Error()
	} else {
		msg += " · 完成"
	}
	lastMu.Lock()
	last = msg
	lastMu.Unlock()
	log.Print(msg)
}

func getLast() string {
	lastMu.Lock()
	defer lastMu.Unlock()
	return last
}

func openDB() error {
	var e error
	db, e = sql.Open("sqlite3", "panel.db")
	if e != nil {
		return e
	}
	db.SetMaxOpenConns(1)
	for _, stmt := range []string{
		"PRAGMA busy_timeout=5000",
		"PRAGMA journal_mode=WAL",
		"PRAGMA synchronous=NORMAL",
		"CREATE TABLE IF NOT EXISTS subscriptions(account_id TEXT PRIMARY KEY,token TEXT UNIQUE NOT NULL)",
		"CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT NOT NULL)",
	} {
		if _, e = db.Exec(stmt); e != nil {
			db.Close()
			return e
		}
	}
	for _, f := range []string{"panel.db", "panel.db-wal", "panel.db-shm"} {
		_ = os.Chmod(f, 0600)
	}
	if err := loadCredVer(); err != nil {
		return err
	}
	return loadPanelPath()
}

func parseSemver(raw string) ([3]int, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return [3]int{}, fmt.Errorf("无效版本号：%q", raw)
	}
	var out [3]int
	for i, p := range parts {
		if p == "" {
			return [3]int{}, fmt.Errorf("无效版本号：%q", raw)
		}
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return [3]int{}, fmt.Errorf("无效版本号：%q", raw)
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return [3]int{}, fmt.Errorf("无效版本号：%q", raw)
		}
		out[i] = n
	}
	return out, nil
}

// compareSemver compares local vs remote by (major, minor, patch) integers.
// Returns -1 when remote > local (upgrade), 0 when equal (same), +1 when local > remote (newer).
func compareSemver(localVer, remoteVer string) (int, error) {
	l, err := parseSemver(localVer)
	if err != nil {
		return 0, err
	}
	r, err := parseSemver(remoteVer)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 3; i++ {
		if l[i] < r[i] {
			return -1, nil
		}
		if l[i] > r[i] {
			return 1, nil
		}
	}
	return 0, nil
}

func updateDecision(localVer, remoteVer string) (string, error) {
	cmp, err := compareSemver(localVer, remoteVer)
	if err != nil {
		return "", err
	}
	switch {
	case cmp < 0:
		return "upgrade", nil
	case cmp == 0:
		return "same", nil
	default:
		return "newer", nil
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(strings.TrimSpace(panelVersion))
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "compare-version" {
		if len(os.Args) != 4 {
			log.Fatal("用法: panel compare-version <本地版本> <远端版本>")
		}
		decision, err := updateDecision(os.Args[2], os.Args[3])
		must(err)
		fmt.Println(decision)
		return
	}
	// The setup command runs as the panel user, before opening any database.
	if len(os.Args) > 1 && os.Args[1] == "access" {
		settings, err := accessCommand(os.Args[2:], os.Stdin, os.Stderr)
		must(err)
		if settings.addr != "" {
			fmt.Print(settings.environment())
		}
		return
	}
	dir := os.Getenv("NAVIE_HOME")
	if dir == "" {
		dir = "state"
	}
	must(os.MkdirAll(dir, 0700))
	must(os.Chdir(dir))
	if len(os.Args) > 1 && os.Args[1] == "sync-core" {
		if !exists(conf) {
			return
		}
		if !exists("panel.db") {
			log.Fatal("未找到面板数据库 panel.db，已阻止启动核心")
		}
		must(openDB())
		defer db.Close()
		must(syncCoreBeforeStart(true))
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "has-dns-cert" {
		if exists("panel.db") {
			must(openDB())
			defer db.Close()
		}
		if hasManagedDNSCerts() {
			return
		}
		os.Exit(1)
	}
	if len(os.Args) > 1 && os.Args[1] == "clean-cache" {
		if exists("panel.db") {
			must(openDB())
			defer db.Close()
		}
		scanOrCleanPanelCache(true)
		pruneAllLogs(getLogRetentionDays(), time.Now())
		return
	}
	must(openDB())
	defer db.Close()
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "reset":
			var nextUser string
			for i := 2; i < len(os.Args); i++ {
				if (os.Args[i] == "-u" || os.Args[i] == "--user") && i+1 < len(os.Args) {
					nextUser = strings.TrimSpace(os.Args[i+1])
					i++
				} else if strings.HasPrefix(os.Args[i], "--user=") {
					nextUser = strings.TrimSpace(strings.TrimPrefix(os.Args[i], "--user="))
				} else if strings.HasPrefix(os.Args[i], "-u=") {
					nextUser = strings.TrimSpace(strings.TrimPrefix(os.Args[i], "-u="))
				}
			}
			must(resetAdminCLI(nextUser, readInput()))
			return
		case "user":
			u, _, err := adminUsername()
			must(err)
			fmt.Println(u)
			return
		case "reset-user":
			var u string
			if len(os.Args) > 2 {
				u = os.Args[2]
			} else {
				u = string(readInput())
			}
			saved, err := resetAdminUserCLI(u)
			must(err)
			fmt.Println("管理员用户名已更新为", saved)
			return
		case "path":
			p := getPanelPath()
			if p == "" {
				p = "/"
			}
			fmt.Println(p)
			return
		case "reset-path":
			_, err := setPanelPath("")
			must(err)
			recordAudit("local-cli", "path", true, "终端重置面板路径为 /")
			fmt.Println("已重置面板路径为 /")
			return
		case "reset-2fa":
			must(saveTOTP(totpState{Enabled: false}))
			recordAudit("local-cli", "totp", true, "终端关闭两步验证")
			fmt.Println("已关闭两步验证")
			return
		}
	}
	adminHash, err := get("admin")
	must(err)
	if adminHash == "" {
		log.Fatal("请先通过标准输入设置密码: sudo naive reset")
	}
	cfg := accessFromEnv()
	tlsConfig, err := cfg.transport(false)
	must(err)
	local = cfg.loopback()
	startSysSampler()
	go syncRenewTimer()
	server := http.Server{Addr: cfg.addr, Handler: routes(), TLSConfig: tlsConfig, ReadHeaderTimeout: 8 * time.Second, ReadTimeout: 3 * time.Minute, WriteTimeout: 3 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	go scheduler()
	log.Print("navie ", cfg.addr)
	if server.TLSConfig != nil {
		must(server.ListenAndServeTLS("", ""))
	} else {
		must(server.ListenAndServe())
	}
}

func readInput() []byte { b, e := io.ReadAll(io.LimitReader(os.Stdin, 1024)); must(e); return b }

func clientKey(r *http.Request) string {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	peer = strings.Trim(peer, "[]")
	// Only honor proxy-forwarded client IP headers when the panel listens on loopback,
	// the peer socket is loopback, and NAVIE_TRUST_PROXY=1 is explicitly enabled.
	if local && os.Getenv("NAVIE_TRUST_PROXY") == "1" {
		if ip := net.ParseIP(peer); ip != nil && ip.IsLoopback() {
			// The trusted proxy must overwrite XFF or append its actual peer.
			values := r.Header.Values("X-Forwarded-For")
			if len(values) > 0 {
				hops := strings.Split(values[len(values)-1], ",")
				if addr, err := netip.ParseAddr(strings.TrimSpace(hops[len(hops)-1])); err == nil {
					return addr.Unmap().String()
				}
			}
		}
	}
	return peer
}

func requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil || proxyHost(r.Host) {
		return true
	}
	if orig := strings.TrimSpace(r.Header.Get("Origin")); strings.HasPrefix(strings.ToLower(orig), "https://") {
		if local {
			return true
		}
		if os.Getenv("NAVIE_TRUST_PROXY") == "1" {
			if u, err := url.Parse(orig); err == nil && normalizeOriginAuthority("https", u.Host) == normalizeOriginAuthority("https", r.Host) {
				return true
			}
		}
	}
	if local {
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
			return true
		}
		if strings.Contains(strings.ToLower(r.Header.Get("CF-Visitor")), `"scheme":"https"`) {
			return true
		}
	}
	return false
}

func hostIsLoopback(authority string) bool {
	h, ok := parseValidHost(authority)
	if !ok {
		return false
	}
	lower := strings.ToLower(h)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func normalizeOriginAuthority(scheme, authority string) string {
	s := strings.TrimSpace(authority)
	if s == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host = strings.Trim(s, "[]")
		port = ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.String()
	} else {
		host = strings.ToLower(host)
	}
	if port == "" || (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		return host
	}
	return net.JoinHostPort(host, port)
}

func sameOriginAPIRequest(r *http.Request) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	orig := strings.TrimSpace(r.Header.Get("Origin"))
	if orig == "" {
		return true
	}
	if orig == "null" {
		return false
	}
	u, err := url.Parse(orig)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if r.TLS != nil && u.Scheme != "https" {
		return false
	}
	if !local && r.TLS == nil && u.Scheme != "http" && os.Getenv("NAVIE_TRUST_PROXY") != "1" {
		return false
	}
	if local && hostIsLoopback(r.Host) && os.Getenv("NAVIE_PROXY_HOST") == "" {
		_, ok := parseValidHost(u.Host)
		return ok
	}
	return normalizeOriginAuthority(u.Scheme, u.Host) == normalizeOriginAuthority(u.Scheme, r.Host)
}

func currentCookiePath() string {
	p := getPanelPath()
	if p == "" {
		return "/"
	}
	return p
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, id string) {
	cookiePath := currentCookiePath()
	// TLS may terminate at a same-host reverse proxy or Cloudflare Tunnel.
	// Proxy scheme headers can only strengthen the cookie Secure flag.
	secure := requestIsHTTPS(r)
	http.SetCookie(w, &http.Cookie{Name: "navie", Value: id, Path: cookiePath, Secure: secure, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func expireSessionCookieAtPath(w http.ResponseWriter, r *http.Request, cookiePath string) {
	if cookiePath == "" {
		cookiePath = "/"
	}
	secure := requestIsHTTPS(r)
	http.SetCookie(w, &http.Cookie{Name: "navie", Value: "", Path: cookiePath, MaxAge: -1, Expires: time.Unix(0, 0), Secure: secure, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func rotateSessionCookiePath(w http.ResponseWriter, r *http.Request, id, prevPath string) {
	if prevPath == "" {
		prevPath = "/"
	}
	nextPath := currentCookiePath()
	setSessionCookie(w, r, id)
	if prevPath != nextPath {
		expireSessionCookieAtPath(w, r, prevPath)
	}
}

func issueSession(w http.ResponseWriter, r *http.Request, ver string) string {
	now := time.Now()
	for k, rec := range sessions {
		if now.After(rec.expires) {
			delete(sessions, k)
		}
	}
	for len(sessions) >= 100 {
		var oldestKey string
		var oldestTime time.Time
		for k, rec := range sessions {
			if oldestKey == "" || rec.expires.Before(oldestTime) {
				oldestKey, oldestTime = k, rec.expires
			}
		}
		if oldestKey == "" {
			break
		}
		delete(sessions, oldestKey)
	}
	id := token()
	sessions[id] = sessionRecord{expires: now.Add(8 * time.Hour), ver: ver}
	setSessionCookie(w, r, id)
	return id
}

func login(w http.ResponseWriter, r *http.Request) (any, error) {
	ip := clientKey(r)
	rlKey := rateLimitKey(ip)
	now := time.Now()
	auth.Lock()
	if len(attempts) >= maxAttemptBuckets {
		evictAttemptBucketsLocked(attempts, now)
	}
	bucket := attempts[rlKey]
	if bucket != nil && bucket.inflight == 0 && now.Sub(bucket.window) > time.Minute {
		bucket.count = 0
		bucket.window = now
	}
	activeFailures := 0
	if bucket != nil && now.Sub(bucket.window) <= time.Minute {
		activeFailures = bucket.count
	}
	if (bucket != nil && activeFailures+bucket.inflight >= maxLoginAttemptsPerMin) ||
		(bucket == nil && len(attempts) >= maxAttemptBuckets) {
		auth.Unlock()
		recordAudit(ip, "login", false, "尝试次数过多触发限流")
		return nil, errors.New("登录尝试过多，请稍后重试")
	}
	if bucket == nil {
		bucket = &attemptBucket{window: now}
		attempts[rlKey] = bucket
	}
	bucket.inflight++
	auth.Unlock()

	settled := false
	defer func() {
		if !settled {
			auth.Lock()
			bucket.inflight--
			auth.Unlock()
		}
	}()

	var in struct{ Username, Password, Code string }
	decodeErr := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in)
	in.Username = strings.TrimSpace(in.Username)
	snap, snapErr := readAdminSnapshot()
	if snapErr != nil {
		return nil, errors.New("读取管理员凭据失败")
	}
	wantUser := snap.user
	adminHash := snap.hash
	hashToCheck := []byte(adminHash)
	if len(hashToCheck) == 0 {
		hashToCheck = dummyBcryptHash
	}
	releaseBcrypt, slotErr := acquireBcryptSlot(r)
	if slotErr != nil {
		return nil, slotErr
	}
	// Always perform bcrypt verification before combining with constant-time username check
	// so response latency never leaks whether a username is valid.
	pwErr := bcrypt.CompareHashAndPassword(hashToCheck, []byte(in.Password))
	releaseBcrypt()
	pwOK := pwErr == nil && adminHash != ""
	userOK := subtle.ConstantTimeCompare([]byte(wantUser), []byte(in.Username)) == 1
	valid := decodeErr == nil && userOK && pwOK

	recordFailure := func(reason string) error {
		auth.Lock()
		now := time.Now()
		bucket.inflight--
		settled = true
		if now.Sub(bucket.window) > time.Minute {
			bucket.window = now
			bucket.count = 0
		}
		bucket.count++
		auth.Unlock()
		recordAudit(ip, "login", false, reason)
		return errors.New(reason)
	}

	if !valid {
		return nil, recordFailure("用户名或口令错误")
	}
	var matchedStep int64
	if snap.totpEnabled {
		if strings.TrimSpace(in.Code) == "" {
			return map[string]any{"needTotp": true}, nil
		}
		var totpOK bool
		matchedStep, totpOK = matchTOTPStep(snap.totpSecret, in.Code, time.Now())
		if !totpOK {
			return nil, recordFailure("两步验证码错误")
		}
		if snap.totpLastStep > 0 && matchedStep <= snap.totpLastStep {
			return nil, recordFailure("两步验证码已使用，请等待新的动态码")
		}
	}

	if hook := beforeLoginIssue; hook != nil {
		hook()
	}

	// Re-verify auth state under credMu right before issuing a session so a concurrent
	// password/username change, 2FA activation, or parallel OTP replay cannot slip through.
	credMu.Lock()
	live, err := readAdminSnapshotLocked()
	if err != nil {
		credMu.Unlock()
		return nil, errors.New("读取管理员凭据失败")
	}
	if live.ver != snap.ver || live.hash != snap.hash || live.user != snap.user ||
		live.totpEnabled != snap.totpEnabled || live.totpSecret != snap.totpSecret {
		credMu.Unlock()
		recordAudit(ip, "login", false, "登录期间管理员凭据或两步验证状态已变更")
		return nil, errCredentialConflict
	}
	if live.totpEnabled {
		if live.totpLastStep > 0 && matchedStep <= live.totpLastStep {
			credMu.Unlock()
			return nil, recordFailure("两步验证码已使用，请等待新的动态码")
		}
		if err := saveTOTP(totpState{Secret: live.totpSecret, Enabled: true, LastStep: matchedStep}); err != nil {
			credMu.Unlock()
			return nil, errors.New("保存两步验证状态失败")
		}
	}
	cachedCredVer = live.ver
	auth.Lock()
	bucket.inflight--
	settled = true
	if bucket.inflight == 0 {
		delete(attempts, rlKey)
	} else {
		bucket.count = 0
	}
	issueSession(w, r, live.ver)
	auth.Unlock()
	credMu.Unlock()

	if snap.totpEnabled {
		recordAudit(ip, "login", true, "用户 "+wantUser+" 口令 + 2FA 登录成功")
	} else {
		recordAudit(ip, "login", true, "用户 "+wantUser+" 登录成功")
	}
	return "ok", nil
}

func updateCredentials(w http.ResponseWriter, r *http.Request, requirePassword bool) (map[string]any, error) {
	ip := clientKey(r)
	rlKey := "cred:" + rateLimitKey(ip)
	if err := checkSecAttempt(rlKey); err != nil {
		recordAudit(ip, "credentials", false, "尝试次数过多触发限流")
		return nil, err
	}
	var in struct{ Current, Username, Next string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		return nil, errors.New("参数格式无效")
	}
	snap, err := readAdminSnapshot()
	if err != nil {
		return nil, errors.New("读取管理员凭据失败")
	}
	releaseBcrypt, slotErr := acquireBcryptSlot(r)
	if slotErr != nil {
		return nil, slotErr
	}
	pwErr := bcrypt.CompareHashAndPassword([]byte(snap.hash), []byte(in.Current))
	releaseBcrypt()
	if snap.hash == "" || pwErr != nil {
		recordSecFailure(rlKey)
		recordAudit(ip, "credentials", false, "当前口令校验失败")
		return nil, errors.New("当前口令错误")
	}

	nextUser := strings.TrimSpace(in.Username)
	userChanged := nextUser != "" && nextUser != snap.user
	if userChanged && !validAdminUsername(nextUser) {
		return nil, errors.New("管理员用户名须为 3–32 位字母、数字、. _ -")
	}

	pwChanged := in.Next != "" || requirePassword
	if pwChanged {
		if err := validateAdminPassword(in.Next); err != nil {
			return nil, err
		}
	}
	if !userChanged && !pwChanged {
		return nil, errors.New("未检测到用户名或口令变更")
	}

	var nextHash string
	if pwChanged {
		h, err := bcrypt.GenerateFromPassword([]byte(in.Next), 12)
		if err != nil {
			return nil, err
		}
		nextHash = string(h)
	}

	if hook := beforeCredentialsCommit; hook != nil {
		hook()
	}

	credMu.Lock()
	tx, err := db.Begin()
	if err != nil {
		credMu.Unlock()
		return nil, err
	}
	defer tx.Rollback()

	readKV := func(k string) (string, error) {
		var v string
		e := tx.QueryRow("SELECT v FROM kv WHERE k=?", k).Scan(&v)
		if e == sql.ErrNoRows {
			return "", nil
		}
		return v, e
	}
	liveUser, err := readKV("admin_user")
	if err != nil {
		credMu.Unlock()
		return nil, err
	}
	liveUser = strings.TrimSpace(liveUser)
	if liveUser == "" {
		liveUser = defaultAdminUser
	}
	liveHash, err := readKV("admin")
	if err != nil {
		credMu.Unlock()
		return nil, err
	}
	liveVer, err := readKV("admin_ver")
	if err != nil {
		credMu.Unlock()
		return nil, err
	}
	// Reject stale updates if another session modified username or password concurrently.
	if liveVer != snap.ver || liveHash != snap.hash || liveUser != snap.user {
		_ = tx.Rollback()
		credMu.Unlock()
		recordAudit(ip, "credentials", false, "管理员凭据并发修改冲突")
		return nil, errCredentialConflict
	}

	if userChanged {
		if _, err := tx.Exec("INSERT OR REPLACE INTO kv VALUES('admin_user',?)", nextUser); err != nil {
			credMu.Unlock()
			return nil, err
		}
	}
	if pwChanged {
		if _, err := tx.Exec("INSERT OR REPLACE INTO kv VALUES('admin',?)", nextHash); err != nil {
			credMu.Unlock()
			return nil, err
		}
	}
	nextVer := token()[:16]
	if _, err := tx.Exec("INSERT OR REPLACE INTO kv VALUES('admin_ver',?)", nextVer); err != nil {
		credMu.Unlock()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		credMu.Unlock()
		return nil, err
	}
	cachedCredVer = nextVer

	finalUser := snap.user
	if userChanged {
		finalUser = nextUser
	}
	// Rotate sessions under credMu so a concurrent conflicting request or in-flight login
	// can never revoke or outlive the winning request's newly issued session.
	auth.Lock()
	clear(sessions)
	delete(secAttempts, rlKey)
	issueSession(w, r, nextVer)
	auth.Unlock()
	clearPendingTOTPs("")
	credMu.Unlock()

	var summary string
	switch {
	case userChanged && pwChanged:
		summary = "修改管理员用户名(" + finalUser + ")与口令并注销其他会话"
	case userChanged:
		summary = "修改管理员用户名为 " + finalUser + " 并注销其他会话"
	default:
		summary = "修改管理员口令并注销其他会话"
	}
	recordAudit(ip, "credentials", true, summary)
	return map[string]any{
		"ok":               true,
		"adminUser":        finalUser,
		"defaultAdminUser": finalUser == defaultAdminUser,
		"userChanged":      userChanged,
		"passwordChanged":  pwChanged,
	}, nil
}

func normalizeAuthority(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host = s
		port = ""
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.String()
	} else {
		host = strings.ToLower(host)
	}
	if port == "" || port == "443" {
		return host
	}
	return net.JoinHostPort(host, port)
}

// Match the explicit HTTPS authority including any non-default port.
// Neither Forwarded nor X-Forwarded-Host can grant access.
func proxyHost(authority string) bool {
	want := os.Getenv("NAVIE_PROXY_HOST")
	return local && want != "" && normalizeAuthority(authority) == normalizeAuthority(want)
}

func parseValidHost(authority string) (string, bool) {
	if authority == "" || strings.ContainsAny(authority, " \t\r\n\x00/\\@?#\"'") {
		return "", false
	}
	var host, port string
	if strings.HasPrefix(authority, "[") {
		if strings.HasSuffix(authority, "]") {
			host = authority[1 : len(authority)-1]
		} else {
			var err error
			host, port, err = net.SplitHostPort(authority)
			if err != nil || !validPort(port, 1) {
				return "", false
			}
		}
		if _, err := netip.ParseAddr(host); err != nil {
			return "", false
		}
		return host, true
	}
	if strings.Contains(authority, ":") {
		var err error
		host, port, err = net.SplitHostPort(authority)
		if err != nil || !validPort(port, 1) {
			return "", false
		}
	} else {
		host = authority
	}
	if host == "" {
		return "", false
	}
	if strings.EqualFold(host, "localhost") {
		return host, true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return host, true
	}
	if len(host) <= 253 && match("[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?([.][a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*", host) {
		return host, true
	}
	return "", false
}

func allowedHost(authority string) bool {
	host, ok := parseValidHost(authority)
	if !ok {
		return false
	}
	if proxyHost(authority) {
		return true
	}
	if local {
		// In default 127.0.0.1 mode (no explicit NAVIE_PROXY_HOST restriction), allow any
		// well-formed Host so SSH tunnels, Lucky (with or without target Host rewrite),
		// and Cloudflare Tunnel work out of the box.
		if os.Getenv("NAVIE_PROXY_HOST") == "" {
			return true
		}
		return strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
	}
	want := os.Getenv("NAVIE_HOST")
	if want == "" {
		return true
	}
	if a, e1 := netip.ParseAddr(host); e1 == nil {
		if b, e2 := netip.ParseAddr(want); e2 == nil {
			return a == b
		}
	}
	return strings.EqualFold(host, want)
}

func startTask(op, initialMsg string, fn func(update func(string)) (any, error)) (*TaskStatus, error) {
	taskMu.Lock()
	if currentJob != nil && currentJob.Running {
		taskMu.Unlock()
		return nil, errTaskBusy
	}
	job := &TaskStatus{
		ID:      token()[:12],
		Op:      op,
		Running: true,
		Message: initialMsg,
		Started: time.Now().Format("01-02 15:04:05"),
	}
	currentJob = job
	snapshot := *job
	taskMu.Unlock()

	go func() {
		var res any
		var err error
		defer func() {
			if rec := recover(); rec != nil {
				err = fmt.Errorf("后台任务异常：%v", rec)
			}
			taskMu.Lock()
			job.Running = false
			job.Done = true
			if err != nil {
				job.Error = err.Error()
			} else {
				job.Result = res
				job.Message = "已完成"
			}
			taskMu.Unlock()
			setLast(op, err)
		}()
		res, err = fn(func(msg string) {
			taskMu.Lock()
			job.Message = msg
			taskMu.Unlock()
		})
	}()
	return &snapshot, nil
}

func getTask() *TaskStatus {
	taskMu.Lock()
	defer taskMu.Unlock()
	if currentJob == nil {
		return nil
	}
	cp := *currentJob
	return &cp
}

func bodyLimit(op string) int64 {
	switch op {
	case "bundle", "install":
		return 96 << 20
	case "apply", "cert", "dns", "restore":
		return 2 << 20
	default:
		return 64 << 10
	}
}

func readLimitedError(err error) error {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		return errors.New("上传内容超过大小限制")
	}
	return err
}

func routes() http.Handler {
	root, _ := fs.Sub(web, "dist")
	static := http.FileServer(http.FS(root))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if !allowedHost(r.Host) {
			http.Error(w, "Host 未获允许。请检查面板访问地址或反向代理的 Host 设置。", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, subscriptionPrefix) {
			serveSubscription(w, r)
			return
		}
		if prefix := getPanelPath(); prefix != "" {
			trimmed := strings.TrimSuffix(prefix, "/")
			if r.URL.Path == trimmed {
				http.Redirect(w, r, prefix, http.StatusFound)
				return
			}
			if !strings.HasPrefix(r.URL.Path, prefix) {
				http.NotFound(w, r)
				return
			}
			r2 := r.Clone(r.Context())
			u := *r.URL
			u.Path = "/" + strings.TrimPrefix(r.URL.Path, prefix)
			r2.URL = &u
			r = r2
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			static.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" || r.Header.Get("X-Navie") != "1" || !sameOriginAPIRequest(r) {
			http.Error(w, "禁止访问", 403)
			return
		}
		op := strings.TrimPrefix(r.URL.Path, "/api/")
		r.Body = http.MaxBytesReader(w, r.Body, bodyLimit(op))
		w.Header().Set("Content-Type", "application/json")
		var result any = "ok"
		var err error
		if op == "login" {
			result, err = login(w, r)
		} else {
			var sid string
			curVer := currentCredVer()
			now := time.Now()
			auth.Lock()
			var ok bool
			for _, ck := range r.Cookies() {
				if ck.Name != "navie" || ck.Value == "" {
					continue
				}
				if rec, exists := sessions[ck.Value]; exists && now.Before(rec.expires) && rec.ver == curVer {
					ok = true
					sid = ck.Value
					break
				}
			}
			if ok && op == "logout" {
				for _, ck := range r.Cookies() {
					if ck.Name == "navie" {
						delete(sessions, ck.Value)
					}
				}
			}
			auth.Unlock()
			if !ok {
				http.Error(w, "请重新登录", 401)
				return
			}
			if op == "logout" {
				clearPendingTOTPs(sid)
				cp := currentCookiePath()
				expireSessionCookieAtPath(w, r, cp)
				if cp != "/" {
					expireSessionCookieAtPath(w, r, "/")
				}
			}
			switch op {
			case "logout":
				recordAudit(clientKey(r), "logout", true, "退出登录")
			case "state", "sys", "task", "releases", "export", "password", "credentials", "dns", "install",
				"audit", "logs/service", "cleanup/scan", "settings/panel-cert",
				"backup", "totp/setup", "totp/enable", "totp/disable", "bundle", "cert":
				result, err = action(op, sid, w, r)
				if op == "password" || op == "credentials" || op == "totp/enable" || op == "totp/disable" || op == "backup" || op == "bundle" || op == "cert" || op == "settings/panel-cert" {
					setLast(op, err)
				}
			default:
				if !lock.TryLock() {
					http.Error(w, "正在处理其他任务，请稍后重试", 409)
					return
				}
				defer lock.Unlock()
				result, err = action(op, sid, w, r)
				setLast(op, err)
			}
		}
		if err != nil {
			err = readLimitedError(err)
			if errors.Is(err, errTaskBusy) || errors.Is(err, errEditConflict) || errors.Is(err, errCredentialConflict) || errors.Is(err, errTOTPAlreadyEnabled) {
				http.Error(w, err.Error(), 409)
				return
			}
			http.Error(w, err.Error(), 400)
			return
		}
		_ = json.NewEncoder(w).Encode(result)
	})
}

func action(op, sid string, w http.ResponseWriter, r *http.Request) (any, error) {
	ip := clientKey(r)
	switch op {
	case "state":
		// Pair the editor payload and revision from the same configuration snapshot.
		lock.Lock()
		c, err := current()
		d, draftErr := loadDraft()
		rev, revErr := revision()
		lock.Unlock()
		if err != nil {
			return nil, err
		}
		if draftErr != nil {
			return nil, draftErr
		}
		if revErr != nil {
			return nil, revErr
		}
		for i := range c.Accounts {
			c.Accounts[i].Password = ""
		}
		ver, err := get("version")
		if err != nil {
			return nil, err
		}
		totpSt, _ := loadTOTP()
		adminUser, isDefUser, err := adminUsername()
		if err != nil {
			return nil, err
		}
		var draftCfg any
		var draftNotes []string
		if d != nil {
			dc := d.Config
			dc.Accounts = append([]Account(nil), dc.Accounts...)
			for i := range dc.Accounts {
				dc.Accounts[i].Password = ""
			}
			draftCfg = dc
			draftNotes = d.Notes
		}
		return map[string]any{
			"config":           c,
			"draft":            draftCfg,
			"draftNotes":       draftNotes,
			"revision":         rev,
			"platform":         runtime.GOOS + " / " + runtime.GOARCH,
			"panelVersion":     strings.TrimSpace(panelVersion),
			"version":          ver,
			"running":          running(),
			"uptime":           time.Since(started).Round(time.Second).String(),
			"last":             getLast(),
			"expiry":           expiry(c),
			"ports":            ports(),
			"udpPorts":         udpPorts(),
			"renewal":          renewalLog(),
			"local":            local,
			"accessMode":       accessFromEnv().label(),
			"panelAccess":      currentPanelAccessView(),
			"panelPath":        getPanelPath(),
			"adminUser":        adminUser,
			"defaultAdminUser": isDefUser,
			"totpEnabled":      totpSt.Enabled,
			"renewTimerActive": renewTimerActive(),
			"logRetentionDays": getLogRetentionDays(),
			"sys":              currentSysStats(),
			"task":             getTask(),
		}, nil
	case "sys":
		return currentSysStats(), nil
	case "logs/service":
		return map[string]string{"logs": readServiceLogs()}, nil
	case "logs/settings":
		var in struct{ RetentionDays int }
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
			return nil, errors.New("参数格式无效")
		}
		if err := setLogRetentionDays(in.RetentionDays); err != nil {
			return nil, err
		}
		label := fmt.Sprintf("%d 天", in.RetentionDays)
		if in.RetentionDays == 0 {
			label = "不限天数（仅限容保护）"
		}
		recordAudit(ip, "logs", true, "设置日志最长保留时间为 "+label)
		return map[string]any{"ok": true, "logRetentionDays": in.RetentionDays}, nil
	case "logs/clear":
		var in struct{ Target string }
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
			return nil, errors.New("参数格式无效")
		}
		tgt := strings.ToLower(strings.TrimSpace(in.Target))
		if err := clearPanelLogs(tgt); err != nil {
			return nil, err
		}
		if tgt != "audit" && tgt != "all" {
			recordAudit(ip, "logs", true, "手动清理日志（"+tgt+"）")
		}
		return map[string]any{"ok": true}, nil
	case "cleanup/scan":
		return scanCleanup(), nil
	case "cleanup/run":
		var in struct {
			Panel  bool `json:"Panel"`
			System bool `json:"System"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
			return nil, errors.New("参数格式无效")
		}
		res, err := runCleanup(in.Panel, in.System)
		if err != nil {
			return nil, err
		}
		recordAudit(ip, "cleanup", true, fmt.Sprintf("执行垃圾与缓存清理（面板:%v 系统:%v）", in.Panel, in.System))
		return res, nil
	case "settings/panel-cert":
		res, err := uploadPanelCert(r)
		if err == nil {
			recordAudit(ip, "access", true, "上传管理面板 HTTPS 证书文件")
		}
		return res, err
	case "settings/access":
		res, err := applyWebPanelAccess(r)
		if err != nil {
			recordAudit(ip, "access", false, "修改面板监听设置失败："+err.Error())
			return nil, err
		}
		recordAudit(ip, "access", true, fmt.Sprintf("修改面板监听地址为 %v", res["addr"]))
		return res, nil
	case "subscription/get", "subscription/reset":
		return subscriptionPath(r.URL.Query().Get("id"), op == "subscription/reset")
	case "draft/discard":
		var input struct{ Revision string }
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&input); err != nil {
			return nil, readLimitedError(err)
		}
		v, err := revision()
		if err != nil {
			return nil, err
		}
		if input.Revision != v {
			return nil, errEditConflict
		}
		if err := clearDraft(); err != nil {
			return nil, err
		}
		recordAudit(ip, "restore", true, "放弃待应用草稿")
		return "ok", nil
	case "task":
		return getTask(), nil
	case "password":
		_, err := updateCredentials(w, r, true)
		return "ok", err
	case "credentials":
		return updateCredentials(w, r, false)
	case "settings/path":
		var in struct{ Path string }
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
			return nil, errors.New("参数格式无效")
		}
		prevPath := currentCookiePath()
		norm, err := setPanelPath(in.Path)
		if err != nil {
			return nil, err
		}
		rotateSessionCookiePath(w, r, sid, prevPath)
		display := norm
		if display == "" {
			display = "/"
		}
		recordAudit(ip, "path", true, "设置面板路径为 "+display)
		return map[string]string{"panelPath": norm}, nil
	case "totp/setup":
		u, _, _ := adminUsername()
		return setupTOTP(sid, u, r.Host)
	case "totp/enable":
		var in struct{ Code string }
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
			return nil, errors.New("参数格式无效")
		}
		if err := enableTOTP(w, r, sid, in.Code); err != nil {
			recordAudit(ip, "totp", false, "启用两步验证失败")
			return nil, err
		}
		recordAudit(ip, "totp", true, "已启用两步验证并注销其他旧会话")
		return "ok", nil
	case "totp/disable":
		var in struct{ Password, Code string }
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
			return nil, errors.New("参数格式无效")
		}
		if err := disableTOTP(r, in.Password, in.Code); err != nil {
			recordAudit(ip, "totp", false, "关闭两步验证失败："+err.Error())
			return nil, err
		}
		recordAudit(ip, "totp", true, "已关闭两步验证")
		return "ok", nil
	case "audit":
		return getAuditLogs(), nil
	case "backup":
		payload, err := exportBackup()
		if err != nil {
			return nil, err
		}
		recordAudit(ip, "backup", true, "导出配置备份")
		return payload, nil
	case "restore":
		prevPath := currentCookiePath()
		res, err := restoreBackup(r.Body)
		if err != nil {
			recordAudit(ip, "restore", false, err.Error())
			return nil, err
		}
		rotateSessionCookiePath(w, r, sid, prevPath)
		recordAudit(ip, "restore", true, "导入恢复配置备份")
		return res, nil
	case "apply":
		var p struct {
			Config   Config
			Revision string
		}
		if e := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&p); e != nil {
			return nil, errors.New("请求格式无效，请检查端口与表单项")
		}
		rev, err := revision()
		if err != nil {
			return nil, err
		}
		if p.Revision != rev {
			return nil, errEditConflict
		}
		oldCfg, err := current()
		if err != nil {
			return nil, err
		}
		if p.Config.Accounts == nil {
			p.Config.Accounts = []Account{}
		}
		draft, err := loadDraft()
		if err != nil {
			return nil, err
		}
		var nextPath *string
		if draft != nil {
			oldCfg = draft.Config
			nextPath = draft.PanelPath
		}
		oldByID := map[string]string{}
		oldByName := map[string]string{}
		for _, old := range oldCfg.Accounts {
			if old.ID != "" {
				oldByID[old.ID] = old.Password
			}
			oldByName[old.Name] = old.Password
		}
		for i, a := range p.Config.Accounts {
			if a.Password == "" {
				if a.ID != "" {
					p.Config.Accounts[i].Password = oldByID[a.ID]
				} else if oldByName[a.Name] != "" {
					p.Config.Accounts[i].Password = oldByName[a.Name]
				}
			}
			if p.Config.Accounts[i].ID == "" {
				p.Config.Accounts[i].ID = token()[:16]
			}
		}
		prevPath := currentCookiePath()
		warn, err := applyWithPath(p.Config, nextPath)
		if err != nil {
			return nil, err
		}
		if nextPath != nil {
			rotateSessionCookiePath(w, r, sid, prevPath)
			return map[string]any{"ok": true, "panelPath": *nextPath, "warning": warn}, nil
		}
		if warn != "" {
			return map[string]any{"ok": true, "warning": warn}, nil
		}
		return "ok", nil
	case "export":
		c, err := current()
		if err != nil {
			return nil, err
		}
		normalizeConfigDomains(&c)
		format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
		if format == "" {
			format = "generic"
		}
		if format != "generic" && format != "singbox" {
			return nil, errors.New("不支持的导出格式")
		}
		proto := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("proto")))
		if proto == "" {
			proto = "https"
		}
		if proto != "https" && proto != "quic" {
			return nil, errors.New("不支持的协议类型")
		}
		if proto == "quic" && !c.QUIC {
			return nil, errors.New("当前未开启 HTTP/3 (QUIC)，请先在代理入口启用并保存")
		}
		domains := configDomains(c)
		selectedHost := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("host")))
		if selectedHost == "" {
			if len(domains) > 0 {
				selectedHost = domains[0]
			}
		} else {
			foundHost := false
			for _, d := range domains {
				if d == selectedHost {
					foundHost = true
					break
				}
			}
			if !foundHost {
				return nil, errors.New("所选域名不在当前配置中")
			}
		}
		for _, a := range c.Accounts {
			if a.Name == r.URL.Query().Get("name") && active(a) {
				label := a.Remark
				if label == "" {
					label = a.Name
				}
				if format == "singbox" {
					includeTUN := strings.TrimSpace(r.URL.Query().Get("tun")) != "0"
					doc := buildSingboxConfig(c, a, selectedHost, proto, includeTUN)
					res := map[string]any{
						"format":  "singbox",
						"proto":   proto,
						"host":    selectedHost,
						"domains": domains,
						"quic":    c.QUIC,
						"tun":     includeTUN,
						"singbox": doc,
					}
					rawOrigin := strings.TrimSpace(r.URL.Query().Get("origin"))
					if rawOrigin == "" {
						res["needOrigin"] = true
						return res, nil
					}
					origin, err := validateExternalOrigin(rawOrigin)
					if err != nil {
						return nil, err
					}
					subPath, err := subscriptionPath(a.ID, false)
					if err != nil {
						return nil, err
					}
					remoteURL := origin + subPath + ".json"
					q := url.Values{}
					if selectedHost != "" && selectedHost != c.Domain {
						q.Set("host", selectedHost)
					}
					if proto == "quic" {
						q.Set("proto", "quic")
					}
					if !includeTUN {
						q.Set("tun", "0")
					}
					if len(q) > 0 {
						remoteURL += "?" + q.Encode()
					}
					uri := singboxImportURI(remoteURL, label)
					qr, qrErr := encodeQR(uri)
					res["needOrigin"] = false
					res["remoteUrl"] = remoteURL
					res["uri"] = uri
					res["qr"] = qr
					if qrErr != nil {
						res["qrError"] = qrErr.Error()
					}
					return res, nil
				}
				proxyURL := fmt.Sprintf("%s://%s:%s@%s:%d", proto, a.Name, a.Password, selectedHost, c.Port)
				uri := fmt.Sprintf("naive+%s://%s:%s@%s:%d?padding=true#%s", proto, a.Name, a.Password, selectedHost, c.Port, url.PathEscape(label))
				qr, qrErr := encodeQR(uri)
				res := map[string]any{
					"format":  "generic",
					"host":    selectedHost,
					"domains": domains,
					"listen":  "socks://127.0.0.1:1080",
					"proxy":   proxyURL,
					"uri":     uri,
					"qr":      qr,
					"proto":   proto,
					"quic":    c.QUIC,
				}
				if qrErr != nil {
					res["qrError"] = qrErr.Error()
				}
				return res, nil
			}
		}
		return nil, errors.New("账号不存在或已停用")
	case "bundle":
		return unpackSite(r.Body, r.URL.Query().Get("type"))
	case "cert":
		return certificate(r)
	case "dns":
		return startDNS(r)
	case "releases":
		return releases()
	case "install":
		return startInstall(r)
	case "start":
		if !exists("core/caddy") || !exists(conf) {
			return nil, errors.New("请先安装核心并应用配置")
		}
		return "ok", startCore("start")
	case "stop":
		return "ok", service("stop")
	case "restart":
		if !exists("core/caddy") || !exists(conf) {
			return nil, errors.New("请先安装核心并应用配置")
		}
		return "ok", startCore("restart")
	}
	return nil, errors.New("未知操作")
}

func revision() (string, error) {
	data, err := get("config")
	if err != nil {
		return "", err
	}
	draft, err := get("draft")
	if err != nil {
		return "", err
	}
	return digest([]byte(data + "\x00" + draft)), nil
}

func exists(p string) bool { _, e := os.Stat(filepath.Clean(p)); return e == nil }
