package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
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
	return len(d) <= 253 && match("([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+([a-z]{2,63}|xn--[a-z0-9-]{2,59})", d)
}

func isLocalHost(host, proxyDomain string) bool {
	h := strings.ToLower(strings.Trim(host, "[]"))
	if h == "" {
		return true
	}
	if h == "localhost" || (proxyDomain != "" && strings.EqualFold(h, proxyDomain)) {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return true
		}
		for _, localIP := range menuIPs() {
			if lip := net.ParseIP(localIP); lip != nil && lip.Equal(ip) {
				return true
			}
		}
	}
	cfg := accessFromEnv()
	if bindHost, _, err := net.SplitHostPort(cfg.addr); err == nil && bindHost != "" && strings.EqualFold(bindHost, h) {
		return true
	}
	if cfg.host != "" && strings.EqualFold(cfg.host, h) {
		return true
	}
	return false
}

func validateUpstream(raw, proxyDomain string, proxyPort int) error {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n\x00{}#") {
		return errors.New("请输入有效的后端地址，例如 http://127.0.0.1:8080 或 https://example.org")
	}
	u, e := url.Parse(raw)
	if e != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("请输入有效的后端地址，例如 http://127.0.0.1:8080 或 https://example.org（不含路径）")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("后端主机名无效")
	}
	if !strings.EqualFold(host, "localhost") && net.ParseIP(host) == nil && !domain(strings.ToLower(host)) {
		return errors.New("后端主机名或 IP 无效")
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	} else if !validPort(port, 1) {
		return errors.New("后端端口无效")
	}
	if isLocalHost(host, proxyDomain) {
		if port == strconv.Itoa(proxyPort) {
			return errors.New("后端地址不能回环到代理端口")
		}
		panelPort := "7891"
		if _, pp, err := net.SplitHostPort(accessFromEnv().addr); err == nil && pp != "" {
			panelPort = pp
		}
		if port == panelPort || port == "7891" {
			return errors.New("不能转发至管理面板端口")
		}
	}
	return nil
}

func validate(c Config) error {
	c.Domain = strings.ToLower(strings.TrimSpace(c.Domain))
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
			return errors.New("请上传静态网站文件（HTML 文件或含 index.html 的 ZIP 压缩包）")
		}
	case "reverse":
		if e := validateUpstream(c.Upstream, c.Domain, c.Port); e != nil {
			return e
		}
	default:
		return errors.New("网站模式无效")
	}
	seen := map[string]bool{}
	ids := map[string]bool{}
	for _, a := range c.Accounts {
		if a.ID != "" {
			if ids[a.ID] {
				return errors.New("账号 ID 重复，请重新导入或创建账号")
			}
			ids[a.ID] = true
		}
		if seen[a.Name] || !match("[a-zA-Z0-9_.-]{1,64}", a.Name) || !match("[a-zA-Z0-9_.~-]{12,128}", a.Password) {
			return errors.New("账号须唯一，密码 12–128 位，只使用英文、数字及 . _ ~ -")
		}
		if len(a.Remark) > 64 || strings.ContainsAny(a.Remark, "\r\n\x00") {
			return errors.New("账号备注不能超过 64 字节或包含换行")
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
	c.Domain = strings.ToLower(strings.TrimSpace(c.Domain))
	protos := "h1 h2"
	if c.QUIC {
		protos = "h1 h2 h3"
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "{\n admin unix//run/navie-core/admin.sock\n auto_https disable_redirects\n acme_ca https://acme-v02.api.letsencrypt.org/directory\n servers :%d {\n  protocols %s\n }\n}\n", c.Port, protos)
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
		u, _ := url.Parse(c.Upstream)
		if u != nil && !isLocalHost(u.Hostname(), c.Domain) {
			fmt.Fprintf(&b, "  reverse_proxy %s {\n   header_up Host {upstream_hostport}\n  }\n", c.Upstream)
		} else {
			fmt.Fprintln(&b, "  reverse_proxy "+c.Upstream)
		}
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
var portFree = isPortFree
var udpPortFree = isUDPPortFree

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

// Check listening sockets in /proc/net/tcp{,6} so unprivileged panel processes
// can accurately detect privileged ports like 80 and 443 without CAP_NET_BIND_SERVICE.
func procListening(port int, files ...string) (inUse bool, ok bool) {
	readable := false
	for _, f := range files {
		fd, err := os.Open(f)
		if err != nil {
			continue
		}
		readable = true
		sc := bufio.NewScanner(fd)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 || fields[3] != "0A" {
				continue
			}
			_, portHex, found := strings.Cut(fields[1], ":")
			if !found {
				continue
			}
			p, err := strconv.ParseUint(portHex, 16, 16)
			if err == nil && int(p) == port {
				fd.Close()
				return true, true
			}
		}
		fd.Close()
	}
	return false, readable
}

// Check bound UDP listening sockets in /proc/net/udp{,6} (state 07 with remote port 0000).
func procUDPListening(port int, files ...string) (inUse bool, ok bool) {
	readable := false
	for _, f := range files {
		fd, err := os.Open(f)
		if err != nil {
			continue
		}
		readable = true
		sc := bufio.NewScanner(fd)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 || fields[3] != "07" || !strings.HasSuffix(fields[2], ":0000") {
				continue
			}
			_, portHex, found := strings.Cut(fields[1], ":")
			if !found {
				continue
			}
			p, err := strconv.ParseUint(portHex, 16, 16)
			if err == nil && int(p) == port {
				fd.Close()
				return true, true
			}
		}
		fd.Close()
	}
	return false, readable
}

func isPortFree(port int) bool {
	if runtime.GOOS == "linux" {
		if inUse, ok := procListening(port, "/proc/net/tcp", "/proc/net/tcp6"); ok {
			return !inUse
		}
	}
	l, e := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if e != nil {
		return false
	}
	l.Close()
	return true
}

func isUDPPortFree(port int) bool {
	if runtime.GOOS == "linux" {
		if inUse, ok := procUDPListening(port, "/proc/net/udp", "/proc/net/udp6"); ok {
			return !inUse
		}
	}
	c, e := net.ListenPacket("udp", fmt.Sprintf(":%d", port))
	if e != nil {
		return false
	}
	c.Close()
	return true
}

func tcpReachable(port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func ports() map[int]bool {
	p := map[int]bool{}
	for _, x := range []int{80, 443, 8443} {
		p[x] = portFree(x)
	}
	return p
}

func udpPorts() map[int]bool {
	p := map[int]bool{}
	for _, x := range []int{443, 8443} {
		p[x] = udpPortFree(x)
	}
	return p
}

func probeTLSConfig(c Config) *tls.Config {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if c.Cert == "file" && c.Chain != "" {
		if pemData, err := os.ReadFile(c.Chain); err == nil {
			pool.AppendCertsFromPEM(pemData)
		}
	}
	return &tls.Config{ServerName: c.Domain, RootCAs: pool}
}

func probeSite(c Config) error {
	addr := fmt.Sprintf("127.0.0.1:%d", c.Port)
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", addr)
	}
	tr := &http.Transport{DialContext: dial, TLSClientConfig: probeTLSConfig(c), DisableKeepAlives: true}
	client := http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Get(fmt.Sprintf("https://%s:%d/", c.Domain, c.Port))
	if e != nil {
		return e
	}
	res.Body.Close()
	if res.StatusCode >= 500 {
		if c.Mode == "reverse" {
			return fmt.Errorf("反代后端返回 HTTP %d，请检查后端地址", res.StatusCode)
		}
		return fmt.Errorf("网站 HTTP %d", res.StatusCode)
	}
	return nil
}

func checkHealth(c Config) error {
	attempts := 12
	delay := 1500 * time.Millisecond
	if c.Cert == "auto" {
		attempts = 20
		delay = 2 * time.Second
	}
	var e error
	for i := 0; i < attempts; i++ {
		if e = verify(c); e == nil {
			return nil
		}
		time.Sleep(delay)
	}
	return e
}

func retryVerify(c Config, attempts int, delay time.Duration) error {
	var e error
	for i := 0; i < attempts; i++ {
		if e = verify(c); e == nil {
			return nil
		}
		if i+1 < attempts {
			time.Sleep(delay)
		}
	}
	return e
}

func isTLSPendingErr(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "tls:") || strings.Contains(s, "x509:") || strings.Contains(s, "handshake") || strings.Contains(s, "eof")
}

const conf = "core/Caddyfile"

func apply(c Config) (string, error) { return applyWithPath(c, nil) }

func applyWithPath(c Config, nextPath *string) (string, error) {
	c.Domain = strings.ToLower(strings.TrimSpace(c.Domain))
	if e := validate(c); e != nil {
		return "", e
	}
	if !exists("core/caddy") {
		return "", errors.New("请先在核心管理中安装 Linux 核心")
	}
	old, err := current()
	if err != nil {
		return "", err
	}
	live := running()
	if (!live || old.Port != c.Port) && !portFree(c.Port) {
		return "", errors.New("TCP 端口已占用，请改用独立端口或先迁移原站")
	}
	if c.QUIC && (!live || old.Port != c.Port || !old.QUIC) && !udpPortFree(c.Port) {
		return "", errors.New("UDP 端口已占用，无法开启 HTTP/3 (QUIC)，请关闭 QUIC 或更换端口")
	}
	site := c.Bundle
	if c.Mode == "template" {
		var e error
		site, e = publish(c)
		if e != nil {
			return "", e
		}
	}
	next := render(c, site)
	prev, err := os.ReadFile(conf)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if e := atomic("core/candidate", next, 0640); e != nil {
		return "", e
	}
	if e := service("start-check"); e != nil {
		return "", e
	}
	if e := atomic(conf, next, 0640); e != nil {
		return "", e
	}
	op := "start"
	if live {
		op = "reload"
	} else {
		if e := atomic(applyStagedFile, []byte(digest(next)+"\n"), 0600); e != nil {
			return "", e
		}
		defer os.Remove(applyStagedFile)
	}
	var warn string
	e := service(op)
	if !live {
		_ = os.Remove(applyStagedFile)
	}
	if e == nil {
		e = health(c)
		if e != nil && c.Cert == "auto" && running() && tcpReachable(c.Port) && isTLSPendingErr(e) {
			warn = "配置已保存并启动核心，但自动证书仍在签发中；请确认域名已解析到本机且 443/80 端口可达，稍后刷新查看证书状态"
			e = nil
		}
	}
	if e == nil {
		d, _ := json.Marshal(c)
		e = commitConfig(d, nextPath)
	}
	if e == nil {
		gcPublic(site, c.Bundle)
		gcCerts(c)
		return warn, nil
	}
	var re error
	if prev != nil {
		re = atomic(conf, prev, 0640)
		if re == nil && live {
			re = service("reload-or-restart")
			if re == nil {
				re = retryVerify(old, 5, time.Second)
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
		return "", fmt.Errorf("%v；恢复失败：%v", e, re)
	}
	return "", fmt.Errorf("%v；已恢复原配置", e)
}

const (
	syncLockFile    = "core/.sync.lock"
	applyStagedFile = "core/.applying"
)

func activeBasicAuth(c Config) []string {
	var out []string
	for _, a := range c.Accounts {
		if active(a) {
			out = append(out, "basic_auth "+a.Name+" "+a.Password)
		}
	}
	return out
}

func extractBasicAuth(caddyfile []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(caddyfile))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "basic_auth ") {
			out = append(out, line)
		}
	}
	return out
}

func withSyncLock(fn func() error) error {
	deadline := time.Now().Add(15 * time.Second)
	for {
		f, err := os.OpenFile(syncLockFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
			_ = f.Close()
			defer os.Remove(syncLockFile)
			return fn()
		}
		if !os.IsExist(err) {
			return err
		}
		if info, statErr := os.Stat(syncLockFile); statErr == nil && time.Since(info.ModTime()) > 2*time.Minute {
			_ = os.Remove(syncLockFile)
			continue
		}
		if time.Now().After(deadline) {
			return errors.New("等待核心配置同步锁超时")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func isApplyStaged(caddyfile []byte) bool {
	info, err := os.Stat(applyStagedFile)
	if err != nil {
		return false
	}
	if time.Since(info.ModTime()) > 2*time.Minute {
		_ = os.Remove(applyStagedFile)
		return false
	}
	raw, err := os.ReadFile(applyStagedFile)
	if err != nil {
		return false
	}
	if strings.TrimSpace(string(raw)) != digest(caddyfile) {
		_ = os.Remove(applyStagedFile)
		return false
	}
	return true
}

// syncCoreCaddyfile ensures core/Caddyfile matches the currently active accounts in panel.db.
// It fails closed on missing/corrupt config, invalid site paths, failed start-check, or write errors.
func syncCoreCaddyfile(allowApplyStaged bool) (changed bool, prev []byte, err error) {
	if !exists(conf) {
		return false, nil, nil
	}
	err = withSyncLock(func() error {
		if !exists(conf) {
			return nil
		}
		data, readErr := os.ReadFile(conf)
		if readErr != nil {
			return readErr
		}
		if allowApplyStaged && isApplyStaged(data) {
			return nil
		}
		rawCfg, getErr := get("config")
		if getErr != nil {
			return getErr
		}
		if strings.TrimSpace(rawCfg) == "" {
			return errors.New("数据库中缺少已保存的代理配置，已阻止更新核心配置")
		}
		c, cfgErr := current()
		if cfgErr != nil {
			return cfgErr
		}
		// Only rewrite when the set of active basic_auth credentials actually changed.
		// This prevents version-upgrade Caddyfile formatting differences from triggering
		// unrequested rewrites/reloads when no account has expired.
		if slices.Equal(extractBasicAuth(data), activeBasicAuth(c)) {
			return nil
		}
		c.Domain = strings.ToLower(strings.TrimSpace(c.Domain))
		if !domain(c.Domain) || c.Port < 1 || c.Port > 65535 || c.Port == 80 {
			return errors.New("配置中的域名或端口无效，已阻止更新核心配置")
		}
		site := c.Bundle
		switch c.Mode {
		case "template":
			re := regexp.MustCompile("/public/([a-f0-9]{48})")
			if m := re.FindSubmatch(data); m != nil && (exists("public/"+string(m[1])+"/index.html") || !exists("public")) {
				site = string(m[1])
			} else {
				var pubErr error
				site, pubErr = publish(c)
				if pubErr != nil {
					return fmt.Errorf("重建模板站点失败：%w", pubErr)
				}
			}
		case "zip":
			if !match("[a-f0-9]{48}", site) || !exists("public/"+site+"/index.html") {
				return errors.New("静态站点目录无效，已阻止更新核心配置")
			}
		case "reverse":
			if upErr := validateUpstream(c.Upstream, c.Domain, c.Port); upErr != nil {
				return upErr
			}
		default:
			return errors.New("网站模式无效，已阻止更新核心配置")
		}
		fresh := render(c, site)
		if bytes.Equal(fresh, data) {
			return nil
		}
		if writeErr := atomic("core/candidate", fresh, 0640); writeErr != nil {
			return writeErr
		}
		if checkErr := service("start-check"); checkErr != nil {
			return checkErr
		}
		if writeErr := atomic(conf, fresh, 0640); writeErr != nil {
			return writeErr
		}
		changed = true
		prev = data
		return nil
	})
	return changed, prev, err
}

func syncCoreBeforeStart(allowApplyStaged bool) error {
	_, _, err := syncCoreCaddyfile(allowApplyStaged)
	return err
}

func expire() error {
	if !exists(conf) || !running() {
		return nil
	}
	changed, prev, err := syncCoreCaddyfile(false)
	if err != nil || !changed {
		return err
	}
	if err := service("reload"); err != nil {
		_ = atomic(conf, prev, 0640)
		return err
	}
	return nil
}

func scheduler() {
	ticker := time.NewTicker(10 * time.Second)
	for ; ; <-ticker.C {
		if lock.TryLock() {
			func() {
				defer lock.Unlock()
				defer func() {
					if rec := recover(); rec != nil {
						setLast("expire", fmt.Errorf("异常：%v", rec))
					}
				}()
				if e := expire(); e != nil {
					setLast("到期处理", e)
				}
			}()
		}
	}
}
