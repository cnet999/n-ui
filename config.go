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
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	lower := strings.ToLower(d)
	if len(d) > 253 || lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return false
	}
	return match("([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+([a-z]{2,63}|xn--[a-z0-9-]{2,59})", d)
}

const maxConfigDomains = 10

func validTLSMin(v string) bool {
	return v == "" || v == "tls1.2" || v == "tls1.3"
}

func normalizeConfigDomains(c *Config) {
	c.Domain = strings.ToLower(strings.TrimSpace(c.Domain))
	c.TLSMin = strings.ToLower(strings.TrimSpace(c.TLSMin))
	if c.TLSMin == "tls1.2" {
		c.TLSMin = ""
	}
	if len(c.ExtraDomains) == 0 {
		c.ExtraDomains = nil
		return
	}
	out := make([]DomainSite, 0, len(c.ExtraDomains))
	for _, ed := range c.ExtraDomains {
		ed.Domain = strings.ToLower(strings.TrimSpace(ed.Domain))
		ed.Mode = strings.ToLower(strings.TrimSpace(ed.Mode))
		if ed.Mode == "" {
			ed.Mode = "inherit"
		}
		ed.Upstream = strings.TrimSpace(ed.Upstream)
		ed.Site = strings.TrimSpace(ed.Site)
		if ed.Mode == "template" && ed.Site == "" {
			ed.Site = "studio"
		}
		ed.Bundle = strings.TrimSpace(ed.Bundle)
		out = append(out, ed)
	}
	c.ExtraDomains = out
}

func configDomains(c Config) []string {
	var out []string
	seen := map[string]bool{}
	if d := strings.ToLower(strings.TrimSpace(c.Domain)); d != "" {
		seen[d] = true
		out = append(out, d)
	}
	for _, ed := range c.ExtraDomains {
		if d := strings.ToLower(strings.TrimSpace(ed.Domain)); d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func isLocalHost(host, proxyDomain string) bool {
	if proxyDomain == "" {
		return isLocalHostAny(host, nil)
	}
	return isLocalHostAny(host, []string{proxyDomain})
}

func sameHostOrIP(a, b string) bool {
	a = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(a), "[]"), "."))
	b = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(b), "[]"), "."))
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	ia, ea := netip.ParseAddr(a)
	ib, eb := netip.ParseAddr(b)
	return ea == nil && eb == nil && ia.Unmap() == ib.Unmap()
}

func extractAuthorityHost(authority string) string {
	s := strings.TrimSpace(authority)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(s, "[]")
}

func isLocalHostAny(host string, proxyDomains []string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	for _, pd := range proxyDomains {
		if pd != "" && sameHostOrIP(h, pd) {
			return true
		}
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		u := addr.Unmap()
		if u.IsLoopback() || u.IsUnspecified() {
			return true
		}
		for _, localIP := range menuIPs() {
			if lip, lErr := netip.ParseAddr(localIP); lErr == nil && lip.Unmap() == u {
				return true
			}
		}
	}
	cfg := accessFromEnv()
	if bindHost := extractAuthorityHost(cfg.addr); bindHost != "" && sameHostOrIP(bindHost, h) {
		return true
	}
	if cfg.host != "" && sameHostOrIP(cfg.host, h) {
		return true
	}
	if proxyH := extractAuthorityHost(cfg.proxy); proxyH != "" && sameHostOrIP(proxyH, h) {
		return true
	}
	return false
}

func validateUpstream(raw, proxyDomain string, proxyPort int) error {
	if proxyDomain == "" {
		return validateUpstreamForDomains(raw, nil, proxyPort)
	}
	return validateUpstreamForDomains(raw, []string{proxyDomain}, proxyPort)
}

func validateUpstreamForDomains(raw string, proxyDomains []string, proxyPort int) error {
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
	if isLocalHostAny(host, proxyDomains) {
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
	normalizeConfigDomains(&c)
	if !domain(c.Domain) || c.Port < 1 || c.Port > 65535 || c.Port == 80 {
		return errors.New("请填写有效域名和 HTTPS 端口")
	}
	if 1+len(c.ExtraDomains) > maxConfigDomains {
		return fmt.Errorf("最多支持配置 %d 个域名（1 个主域名 + %d 个附加域名）", maxConfigDomains, maxConfigDomains-1)
	}
	seenDomains := map[string]bool{c.Domain: true}
	for _, ed := range c.ExtraDomains {
		if !domain(ed.Domain) {
			return fmt.Errorf("附加域名无效：%s", ed.Domain)
		}
		if seenDomains[ed.Domain] {
			return fmt.Errorf("域名重复：%s", ed.Domain)
		}
		seenDomains[ed.Domain] = true
	}
	allDomains := configDomains(c)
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
	if !validTLSMin(c.TLSMin) {
		return errors.New("TLS 协议版本无效（仅支持 TLS 1.2+1.3 或仅 TLS 1.3）")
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
		if e := validateUpstreamForDomains(c.Upstream, allDomains, c.Port); e != nil {
			return e
		}
	default:
		return errors.New("网站模式无效")
	}
	for _, ed := range c.ExtraDomains {
		switch ed.Mode {
		case "", "inherit":
		case "template":
			if !match("studio|journal", ed.Site) || len(ed.Title) > 200 || len(ed.Description) > 5000 {
				return fmt.Errorf("域名 %s 的模板内容无效", ed.Domain)
			}
		case "zip":
			if !match("[a-f0-9]{48}", ed.Bundle) || !exists("public/"+ed.Bundle+"/index.html") {
				return fmt.Errorf("请为域名 %s 上传静态网站文件（HTML 文件或含 index.html 的 ZIP 压缩包）", ed.Domain)
			}
		case "reverse":
			if e := validateUpstreamForDomains(ed.Upstream, allDomains, c.Port); e != nil {
				return fmt.Errorf("域名 %s：%w", ed.Domain, e)
			}
		default:
			return fmt.Errorf("域名 %s 的网站模式无效", ed.Domain)
		}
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

func renderSiteHandler(b *bytes.Buffer, indent, mode, upstream, siteID string, allDomains []string) {
	if mode == "reverse" {
		u, _ := url.Parse(upstream)
		if u != nil && !isLocalHostAny(u.Hostname(), allDomains) {
			fmt.Fprintf(b, "%sreverse_proxy %s {\n%s header_up Host {upstream_hostport}\n%s}\n", indent, upstream, indent, indent)
		} else {
			fmt.Fprintf(b, "%sreverse_proxy %s\n", indent, upstream)
		}
		return
	}
	fmt.Fprintf(b, "%sroot * /var/lib/navie/public/%s\n%sfile_server\n", indent, siteID, indent)
}

func render(c Config, site string) []byte {
	return renderWithSites(c, site, nil)
}

func renderWithSites(c Config, site string, extraSites map[string]string) []byte {
	normalizeConfigDomains(&c)
	allDomains := configDomains(c)
	protos := "h1 h2"
	if c.QUIC {
		protos = "h1 h2 h3"
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "{\n admin unix//run/navie-core/admin.sock\n auto_https disable_redirects\n acme_ca https://acme-v02.api.letsencrypt.org/directory\n servers :%d {\n  protocols %s\n }\n}\n", c.Port, protos)
	addrs := make([]string, 0, len(allDomains)+1)
	addrs = append(addrs, fmt.Sprintf(":%d", c.Port))
	for _, d := range allDomains {
		addrs = append(addrs, fmt.Sprintf("%s:%d", d, c.Port))
	}
	fmt.Fprintf(&b, "%s {\n", strings.Join(addrs, ", "))
	if c.TLSMin == "tls1.3" {
		if c.Cert == "file" {
			fmt.Fprintf(&b, " tls %s %s {\n  protocols tls1.3 tls1.3\n }\n", c.Chain, c.Key)
		} else {
			fmt.Fprintln(&b, " tls {\n  protocols tls1.3 tls1.3\n }")
		}
	} else if c.Cert == "file" {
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
	hasCustomExtra := false
	for _, ed := range c.ExtraDomains {
		if ed.Mode != "" && ed.Mode != "inherit" {
			hasCustomExtra = true
			break
		}
	}
	if !hasCustomExtra {
		renderSiteHandler(&b, "  ", c.Mode, c.Upstream, site, allDomains)
	} else {
		for i, ed := range c.ExtraDomains {
			if ed.Mode == "" || ed.Mode == "inherit" {
				continue
			}
			siteID := ed.Bundle
			if ed.Mode == "template" {
				siteID = extraSites[ed.Domain]
			}
			fmt.Fprintf(&b, "  @site_%d host %s\n  handle @site_%d {\n", i, ed.Domain, i)
			renderSiteHandler(&b, "   ", ed.Mode, ed.Upstream, siteID, allDomains)
			fmt.Fprintln(&b, "  }")
		}
		fmt.Fprintln(&b, "  handle {")
		renderSiteHandler(&b, "   ", c.Mode, c.Upstream, site, allDomains)
		fmt.Fprintln(&b, "  }")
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
	return probeTLSConfigForHost(c, c.Domain)
}

func probeTLSConfigForHost(c Config, host string) *tls.Config {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if c.Cert == "file" && c.Chain != "" {
		if pemData, err := os.ReadFile(c.Chain); err == nil {
			pool.AppendCertsFromPEM(pemData)
		}
	}
	minVer := uint16(tls.VersionTLS12)
	if strings.EqualFold(strings.TrimSpace(c.TLSMin), "tls1.3") {
		minVer = tls.VersionTLS13
	}
	return &tls.Config{ServerName: host, RootCAs: pool, MinVersion: minVer}
}

func probeHost(c Config, host, mode string) error {
	addr := fmt.Sprintf("127.0.0.1:%d", c.Port)
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", addr)
	}
	tr := &http.Transport{DialContext: dial, TLSClientConfig: probeTLSConfigForHost(c, host), DisableKeepAlives: true}
	client := http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Get(fmt.Sprintf("https://%s:%d/", host, c.Port))
	if e != nil {
		return e
	}
	res.Body.Close()
	if res.StatusCode >= 500 {
		if mode == "reverse" {
			return fmt.Errorf("域名 %s 反代后端返回 HTTP %d，请检查后端地址", host, res.StatusCode)
		}
		return fmt.Errorf("域名 %s 网站 HTTP %d", host, res.StatusCode)
	}
	return nil
}

func probeSite(c Config) error {
	normalizeConfigDomains(&c)
	if len(c.ExtraDomains) == 0 {
		return probeHost(c, c.Domain, c.Mode)
	}
	type target struct {
		host string
		mode string
	}
	targets := make([]target, 0, 1+len(c.ExtraDomains))
	targets = append(targets, target{host: c.Domain, mode: c.Mode})
	for _, ed := range c.ExtraDomains {
		m := ed.Mode
		if m == "" || m == "inherit" {
			m = c.Mode
		}
		targets = append(targets, target{host: ed.Domain, mode: m})
	}
	errs := make([]error, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t target) {
			defer wg.Done()
			errs[idx] = probeHost(c, t.host, t.mode)
		}(i, tgt)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func checkHealth(c Config) error {
	attempts := 12
	delay := 1500 * time.Millisecond
	maxWait := 25 * time.Second
	if c.Cert == "auto" {
		attempts = 20
		delay = 2 * time.Second
		maxWait = 35 * time.Second
	}
	deadline := time.Now().Add(maxWait)
	var e error
	for i := 0; i < attempts; i++ {
		if e = verify(c); e == nil {
			return nil
		}
		if i+1 >= attempts || time.Now().Add(delay).After(deadline) {
			break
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
	normalizeConfigDomains(&c)
	if e := validate(c); e != nil {
		return "", e
	}
	if !exists("core/caddy") {
		return "", errors.New("请先在核心管理中安装 Linux 核心")
	}
	if _, err := recoverApply(false); err != nil {
		return "", err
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
	extraSites := map[string]string{}
	keepPublic := []string{site, c.Bundle}
	for _, ed := range c.ExtraDomains {
		if ed.Mode == "template" {
			id, e := publishSite(ed.Site, ed.Title, ed.Description)
			if e != nil {
				return "", e
			}
			extraSites[ed.Domain] = id
			keepPublic = append(keepPublic, id)
		}
		if ed.Bundle != "" {
			keepPublic = append(keepPublic, ed.Bundle)
		}
	}
	next := renderWithSites(c, site, extraSites)
	lease, err := tryFileLease("core/.apply-lock")
	if err != nil {
		return "", err
	}
	if lease == nil {
		return "", errors.New("配置正在应用")
	}
	defer lease.Close()
	var prev []byte
	err = withSyncLock(func() error {
		var err error
		prev, err = os.ReadFile(conf)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if e := atomic("core/candidate", next, 0640); e != nil {
			return e
		}
		if e := service("start-check"); e != nil {
			return e
		}
		journal, err := json.Marshal(pendingApply{Previous: prev, NextHash: digest(next), WasRunning: live})
		if err != nil {
			return err
		}
		if err := set("pending_apply", string(journal)); err != nil {
			return err
		}
		if err := atomic(conf, next, 0640); err != nil {
			return errors.Join(err, clearApplyJournal())
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	op := "start"
	if live {
		op = "reload"
	}
	var warn string
	e := service(op)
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
		gcPublic(keepPublic...)
		gcCerts(c)
		return warn, nil
	}
	var re error
	if prev != nil {
		re = withSyncLock(func() error {
			if err := atomic(conf, prev, 0640); err != nil {
				return err
			}
			_, _, _ = syncCoreCaddyfileLocked(false, false)
			return nil
		})
		if re == nil && live {
			re = service("reload-or-restart")
			if re == nil {
				re = retryVerify(old, 5, time.Second)
				if re != nil && old.Cert == "auto" && running() && tcpReachable(old.Port) && isTLSPendingErr(re) {
					re = nil
				}
			}
		}
	} else {
		re = withSyncLock(func() error {
			if rmErr := os.Remove(conf); rmErr != nil && !os.IsNotExist(rmErr) {
				return rmErr
			}
			return nil
		})
	}
	if !live {
		if se := service("stop"); se != nil {
			re = se
		}
	}
	if re == nil {
		re = clearApplyJournal()
	}
	if re != nil {
		return "", fmt.Errorf("%v；恢复失败：%v", e, re)
	}
	return "", fmt.Errorf("%v；已恢复原配置", e)
}

const syncLockFile = "core/.sync-lease"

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
		f, err := tryFileLease(syncLockFile)
		if err != nil {
			return err
		}
		if f != nil {
			defer f.Close()
			return fn()
		}
		if time.Now().After(deadline) {
			return errors.New("等待核心配置同步锁超时")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func extractSiteIDs(caddyfile []byte) (primarySite string, extraSites map[string]string) {
	extraSites = map[string]string{}
	matcherHost := map[string]string{}
	reMatcher := regexp.MustCompile(`^(@site_\d+)\s+host\s+(\S+)$`)
	reHandle := regexp.MustCompile(`^handle\s+(@site_\d+)\s*\{$`)
	reRoot := regexp.MustCompile(`/public/([a-f0-9]{48})`)

	currentHost := ""
	inDefaultHandle := false
	sc := bufio.NewScanner(bytes.NewReader(caddyfile))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if m := reMatcher.FindStringSubmatch(line); m != nil {
			matcherHost[m[1]] = strings.ToLower(m[2])
			continue
		}
		if m := reHandle.FindStringSubmatch(line); m != nil {
			currentHost = matcherHost[m[1]]
			inDefaultHandle = false
			continue
		}
		if line == "handle {" {
			currentHost = ""
			inDefaultHandle = true
			continue
		}
		if line == "}" {
			currentHost = ""
			inDefaultHandle = false
			continue
		}
		if m := reRoot.FindStringSubmatch(line); m != nil {
			if currentHost != "" {
				extraSites[currentHost] = m[1]
			} else if inDefaultHandle || primarySite == "" {
				primarySite = m[1]
			}
		}
	}
	return primarySite, extraSites
}

// syncCoreCaddyfileLocked updates core/Caddyfile to match active accounts in panel.db.
// Caller MUST hold core/.sync-lease (withSyncLock).
func syncCoreCaddyfileLocked(fullCheck, markReload bool) (changed bool, prev []byte, err error) {
	if !exists(conf) {
		return false, nil, nil
	}
	data, readErr := os.ReadFile(conf)
	if readErr != nil {
		return false, nil, readErr
	}

	rawCfg, getErr := get("config")
	if getErr != nil {
		return false, nil, getErr
	}
	if strings.TrimSpace(rawCfg) == "" {
		return false, nil, errors.New("数据库中缺少已保存的代理配置，已阻止更新核心配置")
	}
	c, cfgErr := current()
	if cfgErr != nil {
		return false, nil, cfgErr
	}
	normalizeConfigDomains(&c)
	// Only rewrite when the set of active basic_auth credentials actually changed.
	// This prevents version-upgrade Caddyfile formatting differences from triggering
	// unrequested rewrites/reloads when no account has expired.
	if !fullCheck && slices.Equal(extractBasicAuth(data), activeBasicAuth(c)) {
		return false, nil, nil
	}
	if !domain(c.Domain) || c.Port < 1 || c.Port > 65535 || c.Port == 80 {
		return false, nil, errors.New("配置中的域名或端口无效，已阻止更新核心配置")
	}
	if !validTLSMin(c.TLSMin) {
		return false, nil, errors.New("配置中的 TLS 协议版本无效，已阻止更新核心配置")
	}
	allDomains := configDomains(c)
	existingPrimary, existingExtras := extractSiteIDs(data)
	site := c.Bundle
	switch c.Mode {
	case "template":
		if existingPrimary != "" && ((!fullCheck && (exists("public/"+existingPrimary+"/index.html") || !exists("public"))) || templateMatches(existingPrimary, c)) {
			site = existingPrimary
		} else {
			var pubErr error
			site, pubErr = publish(c)
			if pubErr != nil {
				return false, nil, fmt.Errorf("重建模板站点失败：%w", pubErr)
			}
		}
	case "zip":
		if !match("[a-f0-9]{48}", site) || !exists("public/"+site+"/index.html") {
			return false, nil, errors.New("静态站点目录无效，已阻止更新核心配置")
		}
	case "reverse":
		if upErr := validateUpstreamForDomains(c.Upstream, allDomains, c.Port); upErr != nil {
			return false, nil, upErr
		}
	default:
		return false, nil, errors.New("网站模式无效，已阻止更新核心配置")
	}
	extraSites := map[string]string{}
	for _, ed := range c.ExtraDomains {
		if !domain(ed.Domain) {
			return false, nil, fmt.Errorf("配置中的附加域名无效：%s", ed.Domain)
		}
		switch ed.Mode {
		case "", "inherit":
		case "template":
			exID := existingExtras[ed.Domain]
			if exID != "" && ((!fullCheck && (exists("public/"+exID+"/index.html") || !exists("public"))) || templateSiteMatches(exID, ed.Site, ed.Title, ed.Description)) {
				extraSites[ed.Domain] = exID
			} else {
				id, pubErr := publishSite(ed.Site, ed.Title, ed.Description)
				if pubErr != nil {
					return false, nil, fmt.Errorf("重建域名 %s 模板站点失败：%w", ed.Domain, pubErr)
				}
				extraSites[ed.Domain] = id
			}
		case "zip":
			if !match("[a-f0-9]{48}", ed.Bundle) || !exists("public/"+ed.Bundle+"/index.html") {
				return false, nil, fmt.Errorf("域名 %s 静态站点目录无效，已阻止更新核心配置", ed.Domain)
			}
		case "reverse":
			if upErr := validateUpstreamForDomains(ed.Upstream, allDomains, c.Port); upErr != nil {
				return false, nil, fmt.Errorf("域名 %s：%w", ed.Domain, upErr)
			}
		default:
			return false, nil, fmt.Errorf("域名 %s 网站模式无效，已阻止更新核心配置", ed.Domain)
		}
	}
	fresh := renderWithSites(c, site, extraSites)
	if bytes.Equal(fresh, data) {
		return false, nil, nil
	}
	if writeErr := atomic("core/candidate", fresh, 0640); writeErr != nil {
		return false, nil, writeErr
	}
	if checkErr := service("start-check"); checkErr != nil {
		return false, nil, checkErr
	}
	if writeErr := atomic(conf, fresh, 0640); writeErr != nil {
		return false, nil, writeErr
	}
	if markReload {
		if markErr := set("reload_pending", "1"); markErr != nil {
			return false, nil, errors.Join(markErr, atomic(conf, data, 0640))
		}
	}
	return true, data, nil
}

// syncCoreCaddyfile ensures core/Caddyfile matches the currently active accounts in panel.db.
// It fails closed on missing/corrupt config, invalid site paths, failed start-check, or write errors.
func syncCoreCaddyfile(fullCheck, markReload bool) (changed bool, prev []byte, err error) {
	if !exists(conf) {
		return false, nil, nil
	}
	err = withSyncLock(func() error {
		if !exists(conf) {
			return nil
		}
		if fullCheck {
			staged, recErr := recoverApply(true)
			if recErr != nil || staged {
				return recErr
			}
		}
		var syncErr error
		changed, prev, syncErr = syncCoreCaddyfileLocked(fullCheck, markReload)
		if syncErr != nil {
			return syncErr
		}
		// Pre-start sync (navie-sync.service) runs right before caddy starts fresh from disk;
		// clear any stale reload_pending when the core is not running so the next expire() tick
		// does not trigger a spurious reload on a freshly launched core.
		if fullCheck && !markReload && !running() {
			if p, pErr := get("reload_pending"); pErr == nil && p != "" {
				_ = set("reload_pending", "")
			}
		}
		return nil
	})
	return changed, prev, err
}

func syncCoreBeforeStart(allowApplyStaged bool) error {
	if !allowApplyStaged {
		if _, err := recoverApply(false); err != nil {
			return err
		}
	}
	// When called from panel sync-core (allowApplyStaged == true), caddy is about to launch
	// from disk directly, so do NOT mark reload_pending. When called from web startCore
	// (allowApplyStaged == false), mark reload_pending so startCore upgrades a no-op start
	// into reload-or-restart if core was already running.
	_, _, err := syncCoreCaddyfile(allowApplyStaged, !allowApplyStaged)
	return err
}

func startCore(op string) error {
	if err := syncCoreBeforeStart(false); err != nil {
		return err
	}
	pending, err := get("reload_pending")
	if err != nil {
		return err
	}
	if op == "start" && pending != "" {
		op = "reload-or-restart"
	}
	if err := service(op); err != nil {
		return err
	}
	invalidateExpiryCache()
	// A plain systemd start can be a no-op. If another process queued a
	// reload during this call, only an actual reload/restart may acknowledge it.
	if op == "start" {
		return nil
	}
	return set("reload_pending", "")
}

func expire() error {
	if _, err := recoverApply(false); err != nil {
		return err
	}
	if !exists(conf) || !running() {
		return nil
	}
	wasPending, err := get("reload_pending")
	if err != nil {
		return err
	}
	changed, prev, err := syncCoreCaddyfile(false, true)
	if err != nil {
		return err
	}
	pending, err := get("reload_pending")
	if err != nil || pending == "" {
		return err
	}
	if err := service("reload"); err != nil {
		if changed {
			err = errors.Join(err, withSyncLock(func() error {
				return atomic(conf, prev, 0640)
			}))
			if wasPending == "" {
				_ = set("reload_pending", "")
			}
		}
		return err
	}
	return set("reload_pending", "")
}

func scheduler() {
	ticker := time.NewTicker(10 * time.Second)
	var lastPrune time.Time
	for now := range ticker.C {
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
				if lastPrune.IsZero() || now.Sub(lastPrune) >= time.Hour {
					lastPrune = now
					pruneAllLogs(getLogRetentionDays(), now)
				}
			}()
		}
	}
}
