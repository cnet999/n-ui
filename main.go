package main

import (
	"crypto/rand"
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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed dist
var web embed.FS

//go:embed VERSION
var panelVersion string

var db *sql.DB
var started = time.Now()
var lock sync.Mutex
var auth sync.Mutex
var sessions = map[string]time.Time{}
var attempts = map[string]*attemptBucket{}
var lastMu sync.Mutex
var last string
var taskMu sync.Mutex
var currentJob *TaskStatus
var local bool

var errTaskBusy = errors.New("已有后台任务正在执行，请等待完成")

type attemptBucket struct {
	count  int
	window time.Time
}

type Account struct {
	ID                      string `json:"ID,omitempty"`
	Name, Password, Expires string
	Enabled                 bool
}

type Config struct {
	Domain, Mode, Upstream, Site, Title, Description, Bundle, Cert, Chain, Key string
	Port                                                                       int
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
	c := Config{Port: 443, Mode: "template", Site: "studio", Title: "林间工作室", Description: "记录城市、自然与日常生活。", Cert: "auto", Accounts: []Account{}}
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
	return nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(strings.TrimSpace(panelVersion))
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
	must(openDB())
	defer db.Close()
	if len(os.Args) > 1 && os.Args[1] == "reset" {
		p := strings.TrimSpace(string(readInput()))
		if len(p) > 72 || len(p) < 12 {
			log.Fatal("密码须为 12–72 字节")
		}
		hash, e := bcrypt.GenerateFromPassword([]byte(p), 12)
		must(e)
		must(set("admin", string(hash)))
		return
	}
	adminHash, err := get("admin")
	must(err)
	if adminHash == "" {
		log.Fatal("请先通过标准输入设置密码: navie-panel reset")
	}
	cfg := accessFromEnv()
	tlsConfig, err := cfg.transport(false)
	must(err)
	local = cfg.loopback()
	server := http.Server{Addr: cfg.addr, Handler: routes(), TLSConfig: tlsConfig, ReadHeaderTimeout: 8 * time.Second, ReadTimeout: 3 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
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
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func issueSession(w http.ResponseWriter, r *http.Request) string {
	now := time.Now()
	for k, t := range sessions {
		if now.After(t) {
			delete(sessions, k)
		}
	}
	for len(sessions) >= 100 {
		var oldestKey string
		var oldestTime time.Time
		for k, t := range sessions {
			if oldestKey == "" || t.Before(oldestTime) {
				oldestKey, oldestTime = k, t
			}
		}
		if oldestKey == "" {
			break
		}
		delete(sessions, oldestKey)
	}
	id := token()
	sessions[id] = now.Add(8 * time.Hour)
	// TLS may terminate at a same-host reverse proxy. Origin can only
	// strengthen the cookie flag, never authorize a request.
	secure := r.TLS != nil || proxyHost(r.Host) || strings.HasPrefix(r.Header.Get("Origin"), "https://")
	http.SetCookie(w, &http.Cookie{Name: "navie", Value: id, Path: "/", Secure: secure, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return id
}

func login(w http.ResponseWriter, r *http.Request) error {
	key := clientKey(r)
	now := time.Now()
	auth.Lock()
	if len(attempts) > 1024 {
		for k, b := range attempts {
			if now.Sub(b.window) > time.Minute {
				delete(attempts, k)
			}
		}
	}
	bucket := attempts[key]
	if bucket != nil && now.Sub(bucket.window) <= time.Minute && bucket.count >= 8 {
		auth.Unlock()
		return errors.New("登录尝试过多，请稍后重试")
	}
	auth.Unlock()

	var in struct{ Password string }
	decodeErr := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in)
	adminHash, dbErr := get("admin")
	if dbErr != nil {
		return errors.New("读取管理员口令失败")
	}
	valid := decodeErr == nil && adminHash != "" && bcrypt.CompareHashAndPassword([]byte(adminHash), []byte(in.Password)) == nil

	auth.Lock()
	defer auth.Unlock()
	now = time.Now()
	if !valid {
		b := attempts[key]
		if b == nil || now.Sub(b.window) > time.Minute {
			b = &attemptBucket{window: now}
			attempts[key] = b
		}
		b.count++
		return errors.New("口令错误")
	}
	delete(attempts, key)
	issueSession(w, r)
	return nil
}

func changePassword(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Current, Next string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		return errors.New("参数格式无效")
	}
	if len(in.Next) < 12 || len(in.Next) > 72 {
		return errors.New("新口令须为 12–72 字节")
	}
	adminHash, err := get("admin")
	if err != nil {
		return errors.New("读取管理员口令失败")
	}
	if bcrypt.CompareHashAndPassword([]byte(adminHash), []byte(in.Current)) != nil {
		return errors.New("当前口令错误")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Next), 12)
	if err != nil {
		return err
	}
	if err := set("admin", string(hash)); err != nil {
		return err
	}
	auth.Lock()
	clear(sessions)
	issueSession(w, r)
	auth.Unlock()
	return nil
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

func allowedHost(authority string) bool {
	if proxyHost(authority) {
		return true
	}
	host, _, err := net.SplitHostPort(authority)
	if err != nil {
		// Host can omit the default port.
		host = authority
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
	}
	if local {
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
	case "apply", "cert", "dns":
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
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if !allowedHost(r.Host) {
			http.Error(w, "Host 未获允许。请检查面板访问地址或反向代理的 Host 设置。", http.StatusForbidden)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			static.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" || r.Header.Get("X-Navie") != "1" {
			http.Error(w, "禁止访问", 403)
			return
		}
		op := strings.TrimPrefix(r.URL.Path, "/api/")
		r.Body = http.MaxBytesReader(w, r.Body, bodyLimit(op))
		w.Header().Set("Content-Type", "application/json")
		var result any = "ok"
		var err error
		if op == "login" {
			err = login(w, r)
		} else {
			c, e := r.Cookie("navie")
			auth.Lock()
			ok := e == nil && time.Now().Before(sessions[c.Value])
			if ok && op == "logout" {
				delete(sessions, c.Value)
			}
			auth.Unlock()
			if !ok {
				http.Error(w, "请重新登录", 401)
				return
			}
			switch op {
			case "logout":
				// done
			case "state", "task", "releases", "export", "password", "dns", "install":
				result, err = action(op, w, r)
				if op == "password" {
					setLast(op, err)
				}
			default:
				if !lock.TryLock() {
					http.Error(w, "正在处理其他任务，请稍后重试", 409)
					return
				}
				defer lock.Unlock()
				result, err = action(op, w, r)
				setLast(op, err)
			}
		}
		if err != nil {
			err = readLimitedError(err)
			if errors.Is(err, errTaskBusy) {
				http.Error(w, err.Error(), 409)
				return
			}
			http.Error(w, err.Error(), 400)
			return
		}
		_ = json.NewEncoder(w).Encode(result)
	})
}

func action(op string, w http.ResponseWriter, r *http.Request) (any, error) {
	switch op {
	case "state":
		c, err := current()
		if err != nil {
			return nil, err
		}
		for i := range c.Accounts {
			c.Accounts[i].Password = ""
		}
		rev, err := revision()
		if err != nil {
			return nil, err
		}
		ver, err := get("version")
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"config":       c,
			"revision":     rev,
			"platform":     runtime.GOOS + " / " + runtime.GOARCH,
			"panelVersion": strings.TrimSpace(panelVersion),
			"version":      ver,
			"running":      running(),
			"uptime":       time.Since(started).Round(time.Second).String(),
			"last":         getLast(),
			"expiry":       expiry(c),
			"ports":        ports(),
			"renewal":      renewalLog(),
			"local":        local,
			"accessMode":   accessFromEnv().label(),
			"task":         getTask(),
		}, nil
	case "task":
		return getTask(), nil
	case "password":
		return "ok", changePassword(w, r)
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
			return nil, errors.New("配置已变更，请刷新")
		}
		oldCfg, err := current()
		if err != nil {
			return nil, err
		}
		if p.Config.Accounts == nil {
			p.Config.Accounts = []Account{}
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
				if a.ID != "" && oldByID[a.ID] != "" {
					p.Config.Accounts[i].Password = oldByID[a.ID]
				} else if oldByName[a.Name] != "" {
					p.Config.Accounts[i].Password = oldByName[a.Name]
				}
			}
			if p.Config.Accounts[i].ID == "" {
				p.Config.Accounts[i].ID = token()[:16]
			}
		}
		warn, err := apply(p.Config)
		if err != nil {
			return nil, err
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
		for _, a := range c.Accounts {
			if a.Name == r.URL.Query().Get("name") && active(a) {
				return map[string]string{"listen": "socks://127.0.0.1:1080", "proxy": fmt.Sprintf("https://%s:%s@%s:%d", a.Name, a.Password, c.Domain, c.Port)}, nil
			}
		}
		return nil, errors.New("账号不存在或已停用")
	case "bundle":
		return unpack(r.Body)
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
		return "ok", service("start")
	case "stop":
		return "ok", service("stop")
	case "restart":
		return "ok", service("restart")
	}
	return nil, errors.New("未知操作")
}

func revision() (string, error) {
	data, err := get("config")
	if err != nil {
		return "", err
	}
	return digest([]byte(data)), nil
}

func exists(p string) bool { _, e := os.Stat(filepath.Clean(p)); return e == nil }
