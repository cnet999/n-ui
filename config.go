package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"

	"regexp"
	"runtime"
	"strings"
	"time"
)

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func active(a Account) bool {
	if !a.Enabled {
		return false
	}
	if a.Expires == "" {
		return true
	}
	t, e := time.Parse(time.RFC3339, a.Expires)
	return e == nil && t.After(time.Now())
}
func match(p, s string) bool { return regexp.MustCompile("^(" + p + ")$").MatchString(s) }
func domain(d string) bool {
	return len(d) <= 253 && match("([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}", d)
}
func validate(c Config) error {
	if !domain(c.Domain) || c.Port < 1 || c.Port > 65535 || c.Port == 80 {
		return errors.New("请填写有效域名和 HTTPS 端口")
	}
	if c.Cert == "auto" {
		if c.Port != 443 {
			return errors.New("独立端口请选择 DNS 或已有证书")
		}
	} else if c.Cert == "file" {
		if e := checkPair(c); e != nil {
			return e
		}
	} else {
		return errors.New("证书类型无效")
	}
	switch c.Mode {
	case "template":
		if !match("studio|journal", c.Site) || len(c.Title) > 200 || len(c.Description) > 5000 {
			return errors.New("模板内容无效")
		}
	case "zip":
		if !match("[a-f0-9]{48}", c.Bundle) || !exists("public/"+c.Bundle+"/index.html") {
			return errors.New("请上传含 index.html 的站点压缩包")
		}
	case "reverse":
		u, e := url.Parse(c.Upstream)
		if e != nil || !match("https?://[a-zA-Z0-9.-]+:[0-9]{1,5}", c.Upstream) || u.Hostname() == "" || u.Port() == fmt.Sprint(c.Port) || u.Port() == "7891" {
			return errors.New("请输入后端地址，例如 http://127.0.0.1:8080，避免回环及管理端口")
		}
		panel := os.Getenv("NAVIE_ADDR")
		if panel != "" && strings.HasSuffix(panel, ":"+u.Port()) {
			return errors.New("不能转发至管理端口")
		}
	default:
		return errors.New("网站模式无效")
	}
	seen := map[string]bool{}
	for _, a := range c.Accounts {
		if seen[a.Name] || !match("[a-zA-Z0-9_.-]{1,64}", a.Name) || !match("[a-zA-Z0-9_.~-]{12,128}", a.Password) {
			return errors.New("账号须唯一，密码 12–128 位，只使用英文、数字及 . _ ~ -")
		}
		seen[a.Name] = true
		if a.Expires != "" {
			if _, e := time.Parse(time.RFC3339, a.Expires); e != nil {
				return errors.New("到期时间无效")
			}
		}
	}
	return nil
}
func render(c Config, site string) []byte {
	var b bytes.Buffer
	fmt.Fprintln(&b, "{\n admin unix//run/navie-core/admin.sock\n auto_https disable_redirects\n acme_ca https://acme-v02.api.letsencrypt.org/directory\n}")
	fmt.Fprintf(&b, ":%d, %s:%d {\n", c.Port, c.Domain, c.Port)
	if c.Cert == "file" {
		fmt.Fprintf(&b, " tls %s %s\n", c.Chain, c.Key)
	}
	fmt.Fprintln(&b, " route {")
	var lines []string
	for _, a := range c.Accounts {
		if active(a) {
			lines = append(lines, "   basic_auth "+a.Name+" "+a.Password)
		}
	}
	if len(lines) > 0 {
		fmt.Fprintf(&b, "  forward_proxy {\n%s\n   hide_ip\n   hide_via\n   probe_resistance\n  }\n", strings.Join(lines, "\n"))
	}
	if c.Mode == "reverse" {
		fmt.Fprintln(&b, "  reverse_proxy "+c.Upstream)
	} else {
		fmt.Fprintln(&b, "  root * /var/lib/navie/public/"+site+"\n  file_server")
	}
	fmt.Fprintln(&b, " }\n}")
	return b.Bytes()
}
func atomic(p string, b []byte, m os.FileMode) error {
	tmp := p + "." + token()
	if e := os.WriteFile(tmp, b, m); e != nil {
		return e
	}
	defer os.Remove(tmp)
	if e := os.Chmod(tmp, m); e != nil {
		return e
	}
	return os.Rename(tmp, p)
}
func command(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, e := cmd.Output()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return strings.TrimSpace(string(out)), e
}

var service = systemService
var running = isRunning
var health = checkHealth
var verify = probeSite

func systemService(op string) error {
	if runtime.GOOS != "linux" {
		return errors.New("需要 Linux systemd 运行环境")
	}
	unit := "navie-core.service"
	if op == "inspect" || op == "validate" {
		unit = "navie-" + op + ".service"
		op = "start"
	}
	if op == "start-check" {
		op = "start"
		unit = "navie-check.service"
	}
	_, e := command(100*time.Second, "sudo", "-n", "/usr/bin/systemctl", op, unit)
	if e != nil {
		return fmt.Errorf("核心 %s 失败，请检查 journalctl -u navie-core", op)
	}
	return nil
}
func isRunning() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	_, e := command(3*time.Second, "systemctl", "is-active", "--quiet", "navie-core.service")
	return e == nil
}
func free(port int) bool {
	l, e := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if e != nil {
		return false
	}
	l.Close()
	return true
}
func ports() map[int]bool {
	p := map[int]bool{}
	for _, x := range []int{80, 443, 8443} {
		p[x] = free(x)
	}
	return p
}
func probeSite(c Config) error {
	addr := fmt.Sprintf("127.0.0.1:%d", c.Port)
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", addr)
	}
	tr := &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{ServerName: c.Domain}, DisableKeepAlives: true}
	client := http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Get(fmt.Sprintf("https://%s:%d/", c.Domain, c.Port))
	if e != nil {
		return e
	}
	res.Body.Close()
	if res.StatusCode >= 500 {
		return fmt.Errorf("网站 HTTP %d", res.StatusCode)
	}
	for _, a := range c.Accounts {
		if active(a) {
			conn, e := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", addr, &tls.Config{ServerName: c.Domain})
			if e != nil {
				return e
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(6 * time.Second))
			fmt.Fprintf(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic %s\r\n\r\n", base64.StdEncoding.EncodeToString([]byte(a.Name+":"+a.Password)))
			buf := make([]byte, 12)
			if _, e = io.ReadFull(conn, buf); e != nil || !strings.HasSuffix(string(buf), " 200") {
				return errors.New("认证代理检查失败，请检查出站连接")
			}
			break
		}
	}
	return nil
}
func checkHealth(c Config) error {
	var e error
	for i := 0; i < 12; i++ {
		if e = verify(c); e == nil {
			return nil
		}
		time.Sleep(2 * time.Second)
	}
	return e
}

const conf = "core/Caddyfile"

func apply(c Config) error {
	if e := validate(c); e != nil {
		return e
	}
	if !exists("core/caddy") {
		return errors.New("请先在核心管理中安装 Linux 核心")
	}
	old := current()
	live := running()
	if (!live || old.Port != c.Port) && !free(c.Port) {
		return errors.New("端口已占用，请改用独立端口或先迁移原站")
	}
	site := c.Bundle
	if c.Mode == "template" {
		var e error
		site, e = publish(c)
		if e != nil {
			return e
		}
	}
	next := render(c, site)
	prev, err := os.ReadFile(conf)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if e := atomic("core/candidate", next, 0640); e != nil {
		return e
	}
	if e := service("start-check"); e != nil {
		return e
	}
	if e := atomic(conf, next, 0640); e != nil {
		return e
	}
	op := "start"
	if live {
		op = "reload"
	}
	e := service(op)
	if e == nil {
		e = health(c)
	}
	if e == nil {
		d, _ := json.Marshal(c)
		e = set("config", string(d))
	}
	if e == nil {
		return nil
	}
	var re error
	if prev != nil {
		re = atomic(conf, prev, 0640)
		if re == nil && live {
			re = service("reload-or-restart")
			if re == nil {
				re = verify(old)
			}
		}
	} else {
		re = os.Remove(conf)
	}
	if !live {
		if se := service("stop"); se != nil {
			re = se
		}
	}
	if re != nil {
		return fmt.Errorf("%v；恢复失败：%v", e, re)
	}
	return fmt.Errorf("%v；已恢复原配置", e)
}
func expire() error {
	if !exists(conf) || !running() {
		return nil
	}
	c := current()
	data, e := os.ReadFile(conf)
	if e != nil {
		return e
	}
	site := c.Bundle
	if c.Mode == "template" {
		re := regexp.MustCompile("/public/([a-f0-9]{48})")
		m := re.FindSubmatch(data)
		if m == nil {
			return errors.New("站点目录无效")
		}
		site = string(m[1])
	}
	fresh := render(c, site)
	if bytes.Equal(fresh, data) {
		return nil
	}
	if e = atomic(conf, fresh, 0640); e != nil {
		return e
	}
	if e = service("reload"); e != nil {
		_ = atomic(conf, data, 0640)
		return e
	}
	return nil
}
func scheduler() {
	ticker := time.NewTicker(10 * time.Second)
	for ; ; <-ticker.C {
		if lock.TryLock() {
			if e := expire(); e != nil {
				last = "到期处理失败：" + e.Error()
			}
			lock.Unlock()
		}
	}
}
