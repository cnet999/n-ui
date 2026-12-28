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
var sessions = map[string]time.Time{}
var auth sync.Mutex
var failures int
var window time.Time
var last string
var local bool

type Account struct {
	Name, Password, Expires string
	Enabled                 bool
}
type Config struct {
	Domain, Mode, Upstream, Site, Title, Description, Bundle, Cert, Chain, Key string
	Port                                                                       int
	Accounts                                                                   []Account
}

func token() string { b := make([]byte, 24); rand.Read(b); return hex.EncodeToString(b) }
func get(k string) string {
	var v string
	err := db.QueryRow("SELECT v FROM kv WHERE k=?", k).Scan(&v)
	if err != nil && err != sql.ErrNoRows {
		panic(err)
	}
	return v
}
func set(k, v string) error { _, e := db.Exec("INSERT OR REPLACE INTO kv VALUES(?,?)", k, v); return e }
func current() Config {
	c := Config{Port: 443, Mode: "template", Site: "studio", Title: "林间工作室", Description: "记录城市、自然与日常生活。", Cert: "auto", Accounts: []Account{}}
	if data := get("config"); data != "" {
		must(json.Unmarshal([]byte(data), &c))
	}
	return c
}
func must(e error) {
	if e != nil {
		log.Fatal(e)
	}
}
func openDB() error {
	var e error
	db, e = sql.Open("sqlite3", "panel.db")
	if e != nil {
		return e
	}
	db.SetMaxOpenConns(1)
	_, e = db.Exec("CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT NOT NULL)")
	return e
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
			log.Fatal("密码至少 12 位")
		}
		hash, e := bcrypt.GenerateFromPassword([]byte(p), 12)
		must(e)
		must(set("admin", string(hash)))
		return
	}
	if get("admin") == "" {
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
func login(w http.ResponseWriter, r *http.Request) error {
	auth.Lock()
	defer auth.Unlock()
	now := time.Now()
	if now.Sub(window) > time.Minute {
		window = now
		failures = 0
	}
	if failures >= 8 {
		return errors.New("登录尝试过多，请稍后重试")
	}
	var in struct{ Password string }
	if json.NewDecoder(r.Body).Decode(&in) != nil || bcrypt.CompareHashAndPassword([]byte(get("admin")), []byte(in.Password)) != nil {
		failures++
		return errors.New("口令错误")
	}
	for k, t := range sessions {
		if now.After(t) {
			delete(sessions, k)
		}
	}
	id := token()
	sessions[id] = now.Add(8 * time.Hour)
	// TLS may terminate at a same-host reverse proxy. Origin can only
	// strengthen the cookie flag, never authorize a request.
	secure := r.TLS != nil || proxyHost(r.Host) || strings.HasPrefix(r.Header.Get("Origin"), "https://")
	http.SetCookie(w, &http.Cookie{Name: "navie", Value: id, Path: "/", Secure: secure, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return nil
}

// Match the explicit HTTPS authority including any non-default port.
// Neither Forwarded nor X-Forwarded-Host can grant access.
func proxyHost(authority string) bool {
	want := os.Getenv("NAVIE_PROXY_HOST")
	return local && want != "" && strings.EqualFold(authority, want)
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
	return want == "" || strings.EqualFold(host, want)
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
		r.Body = http.MaxBytesReader(w, r.Body, 96<<20)
		w.Header().Set("Content-Type", "application/json")
		op := strings.TrimPrefix(r.URL.Path, "/api/")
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
			if op != "logout" {
				if !lock.TryLock() {
					http.Error(w, "正在处理其他任务，请稍后重试", 409)
					return
				}
				defer lock.Unlock()
				result, err = action(op, r)
				if op != "state" && op != "releases" {
					last = time.Now().Format("01-02 15:04") + " " + op
					if err != nil {
						last += " · " + err.Error()
					} else {
						last += " · 完成"
					}
					log.Print(last)
				}
			}
		}
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		json.NewEncoder(w).Encode(result)
	})
}
func action(op string, r *http.Request) (any, error) {
	switch op {
	case "state":
		c := current()
		for i := range c.Accounts {
			c.Accounts[i].Password = ""
		}
		return map[string]any{"config": c, "revision": revision(), "platform": runtime.GOOS + " / " + runtime.GOARCH, "panelVersion": strings.TrimSpace(panelVersion), "version": get("version"), "running": running(), "uptime": time.Since(started).Round(time.Second).String(), "last": last, "expiry": expiry(c), "ports": ports(), "renewal": renewalLog(), "local": local, "accessMode": accessFromEnv().label()}, nil
	case "apply":
		var p struct {
			Config   Config
			Revision string
		}
		if e := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&p); e != nil {
			return nil, e
		}
		if p.Revision != revision() {
			return nil, errors.New("配置已变更，请刷新")
		}
		for i, a := range p.Config.Accounts {
			if a.Password == "" {
				for _, old := range current().Accounts {
					if a.Name == old.Name {
						p.Config.Accounts[i].Password = old.Password
					}
				}
			}
		}
		return "ok", apply(p.Config)
	case "export":
		c := current()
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
		return issue(r)
	case "releases":
		return releases()
	case "install":
		return "ok", install(r)
	case "restart":
		return "ok", service("restart")
	}
	return nil, errors.New("未知操作")
}
func revision() string     { return digest([]byte(get("config"))) }
func exists(p string) bool { _, e := os.Stat(filepath.Clean(p)); return e == nil }
