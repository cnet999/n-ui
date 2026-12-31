package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func renewalLog() string {
	b, _ := os.ReadFile("renewal.log")
	if len(b) > 4096 {
		b = b[len(b)-4096:]
	}
	return string(b)
}

func pair(c Config) (*x509.Certificate, error) {
	for _, p := range []string{c.Chain, c.Key} {
		if !match("/(etc/navie/certs|var/lib/navie/certs)/[A-Za-z0-9_./-]+", p) || filepath.Clean(p) != p {
			return nil, errors.New("请将证书文件放在 /etc/navie/certs/ 或 /var/lib/navie/certs/")
		}
	}
	p, e := tls.LoadX509KeyPair(c.Chain, c.Key)
	if e != nil {
		return nil, e
	}
	return x509.ParseCertificate(p.Certificate[0])
}

func checkPair(c Config) error {
	crt, e := pair(c)
	if e != nil {
		return e
	}
	if time.Now().After(crt.NotAfter) || time.Now().Before(crt.NotBefore) {
		return errors.New("证书不在有效期内")
	}
	domains := configDomains(c)
	if len(domains) == 0 {
		return errors.New("请先填写有效域名")
	}
	for _, d := range domains {
		if err := crt.VerifyHostname(d); err != nil {
			if len(domains) == 1 {
				return err
			}
			return fmt.Errorf("证书未覆盖域名 %s，请上传包含全部域名的多域名/通配符证书或通过 DNS 重新签发（%v）", d, err)
		}
	}
	return nil
}

func expiry(c Config) string {
	if c.Cert == "file" {
		if x, e := pair(c); e == nil {
			return x.NotAfter.Format(time.DateOnly)
		}
	}
	domains := configDomains(c)
	if len(domains) > 0 && running() {
		var earliest time.Time
		for _, d := range domains {
			conn, e := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", "127.0.0.1:"+strconv.Itoa(c.Port), probeTLSConfigForHost(c, d))
			if e == nil {
				if len(conn.ConnectionState().PeerCertificates) > 0 {
					t := conn.ConnectionState().PeerCertificates[0].NotAfter
					if earliest.IsZero() || t.Before(earliest) {
						earliest = t
					}
				}
				conn.Close()
			}
		}
		if !earliest.IsZero() {
			return earliest.Format(time.DateOnly)
		}
	}
	return ""
}

func parseRequestDomains(primary string, extra []string) ([]string, error) {
	var raw []string
	if s := strings.TrimSpace(primary); s != "" {
		raw = append(raw, s)
	}
	raw = append(raw, extra...)
	var out []string
	seen := map[string]bool{}
	for _, item := range raw {
		d := strings.ToLower(strings.TrimSpace(item))
		if d == "" {
			continue
		}
		if !domain(d) {
			return nil, fmt.Errorf("域名无效：%s", d)
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil, errors.New("请先填写有效域名")
	}
	if len(out) > maxConfigDomains {
		return nil, fmt.Errorf("最多支持 %d 个域名", maxConfigDomains)
	}
	return out, nil
}

func domainBaseTwoLabels(d string) string {
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return d
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}

func buildDomainCheckConfig(domains []string, chain, key string) Config {
	c := Config{Domain: domains[0], Chain: chain, Key: key}
	for _, d := range domains[1:] {
		c.ExtraDomains = append(c.ExtraDomains, DomainSite{Domain: d})
	}
	return c
}

func paths() (Config, error) {
	dir := "/var/lib/navie/certs/" + token()
	e := os.MkdirAll(dir, 0750)
	return Config{Chain: dir + "/fullchain.pem", Key: dir + "/key.pem"}, e
}

func dnsCertPaths(dom string) (Config, error) {
	dir := "/var/lib/navie/certs/dns-" + dom
	e := os.MkdirAll(dir, 0750)
	return Config{Chain: dir + "/fullchain.pem", Key: dir + "/key.pem"}, e
}

func certificate(r *http.Request) (any, error) {
	var in struct {
		Domain  string
		Domains []string
		Chain   string
		Key     string
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		return nil, errors.New("请求格式无效")
	}
	domains, err := parseRequestDomains(in.Domain, in.Domains)
	if err != nil {
		return nil, err
	}
	c, e := paths()
	if e != nil {
		return nil, e
	}
	chk := buildDomainCheckConfig(domains, c.Chain, c.Key)
	if e = atomic(c.Chain, []byte(in.Chain), 0640); e == nil {
		e = atomic(c.Key, []byte(in.Key), 0640)
	}
	if e == nil {
		e = checkPair(chk)
	}
	if e != nil {
		os.RemoveAll(filepath.Dir(c.Key))
		return nil, e
	}
	c.Domain = domains[0]
	return c, nil
}

var blockedEnvPrefixes = []string{
	"LD_", "DYLD_", "BASH_", "GO", "HTTP_", "HTTPS_", "NO_PROXY", "ALL_PROXY",
	"SSL_", "OPENSSL_", "PYTHON", "PERL", "RUBY", "NODE_", "JAVA_", "XDG_", "PATH",
}

func checkPluginOption(script []byte, key string) bool {
	if !match("[A-Za-z][A-Za-z0-9]+_[a-zA-Z0-9_]+", key) {
		return false
	}
	upper := strings.ToUpper(key)
	for _, p := range blockedEnvPrefixes {
		if strings.HasPrefix(upper, p) {
			return false
		}
	}
	quoted := regexp.QuoteMeta(key)
	optLine := regexp.MustCompile(`(?m)^[ \t]*` + quoted + `(?:[ \t=]|$)`)
	confRef := regexp.MustCompile(`_readaccountconf(?:_mutable)?\s+"?` + quoted + `"?(?:\s|$|;)`)
	return optLine.Match(script) || confRef.Match(script)
}

func sanitizeOutput(out string, creds map[string]string) string {
	s := out
	for _, v := range creds {
		if len(v) >= 4 {
			s = strings.ReplaceAll(s, v, "***")
		}
	}
	s = strings.TrimSpace(s)
	if len(s) > 400 {
		s = s[len(s)-400:]
	}
	return s
}

type dnsReq struct {
	Domain, Provider, Email string
	Domains                 []string
	Wildcard                bool
	Credentials             map[string]string
}

var acmeHome = "/var/lib/navie/.acme.sh"

func startDNS(r *http.Request) (any, error) {
	var in dnsReq
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		return nil, errors.New("请求格式无效")
	}
	domains, err := parseRequestDomains(in.Domain, in.Domains)
	if err != nil {
		return nil, err
	}
	in.Domain = domains[0]
	in.Domains = domains
	in.Provider = strings.TrimSpace(in.Provider)
	in.Email = strings.TrimSpace(in.Email)
	if !match("[a-z0-9_]+", in.Provider) || !strings.Contains(in.Email, "@") || strings.HasPrefix(in.Email, "-") {
		return nil, errors.New("请检查域名、邮箱和服务商")
	}
	home := acmeHome
	plugin := "dns_" + in.Provider
	data, e := os.ReadFile(filepath.Join(home, "dnsapi", plugin+".sh"))
	if e != nil {
		return nil, errors.New("请先在服务器运行 sudo navie tools 安装 acme.sh，并确认 DNS 插件可用")
	}
	env := os.Environ()
	cleaned := map[string]string{}
	for rawK, rawV := range in.Credentials {
		k := strings.TrimSpace(rawK)
		v := strings.TrimSpace(rawV)
		if v == "" {
			continue
		}
		if !checkPluginOption(data, k) {
			return nil, fmt.Errorf("参数 %s 未在 DNS 插件中声明", k)
		}
		cleaned[k] = v
		env = append(env, k+"="+v)
	}
	in.Credentials = cleaned
	if len(cleaned) == 0 {
		if in.Provider == "cf" {
			return nil, errors.New("请填写 Cloudflare API Token（CF_Token）")
		}
		return nil, errors.New("请填写 DNS 服务商 API 凭据")
	}
	if in.Provider == "cf" {
		if cleaned["CF_Token"] == "" && (cleaned["CF_Key"] == "" || cleaned["CF_Email"] == "") {
			return nil, errors.New("请填写 Cloudflare API Token（CF_Token）")
		}
		if cleaned["CF_Zone_ID"] != "" && len(domains) > 1 {
			base := domainBaseTwoLabels(domains[0])
			for _, d := range domains[1:] {
				if domainBaseTwoLabels(d) != base {
					return nil, errors.New("多个不同根域名不能共用单个 CF_Zone_ID，请留空 CF_Zone_ID 让 acme.sh 自动按 CF_Token 匹配各域名")
				}
			}
		}
	}
	return startTask("dns", "正在通过 DNS 验证签发证书…", func(update func(string)) (any, error) {
		return issueDNS(home, plugin, in, env, update)
	})
}

func issueDNS(home, plugin string, in dnsReq, env []string, update func(string)) (any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	run := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, filepath.Join(home, "acme.sh"), append([]string{"--home", home, "--server", "letsencrypt"}, args...)...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return sanitizeOutput(string(out), in.Credentials), err
	}
	domains := in.Domains
	if len(domains) == 0 && in.Domain != "" {
		domains = []string{in.Domain}
	}
	args := []string{"--issue", "--dns", plugin, "--accountemail", in.Email}
	seenWild := map[string]bool{}
	for _, d := range domains {
		args = append(args, "-d", d)
		if in.Wildcard && !seenWild[d] {
			seenWild[d] = true
			args = append(args, "-d", "*."+d)
		}
	}
	args = append(args, "--keylength", "ec-384")
	if out, e := run(args...); e != nil && cmdCode(e) != 2 {
		log.Printf("acme.sh issue failed: %v\n%s", e, out)
		if out != "" {
			return nil, fmt.Errorf("签发失败：%s", lastLine(out))
		}
		return nil, errors.New("签发失败，请核对 DNS 凭据、域名和解析权限")
	}
	if update != nil {
		update("正在安装并校验签发的证书…")
	}
	c, e := dnsCertPaths(domains[0])
	if e != nil {
		return nil, e
	}
	chk := buildDomainCheckConfig(domains, c.Chain, c.Key)
	for _, f := range []string{c.Chain, c.Key} {
		if !exists(f) {
			if e = atomic(f, nil, 0640); e != nil {
				return nil, e
			}
		} else {
			_ = os.Chmod(f, 0640)
		}
	}
	if out, e := run("--install-cert", "-d", domains[0], "--ecc", "--fullchain-file", c.Chain, "--key-file", c.Key, "--reloadcmd", "/usr/local/lib/navie/renew"); e != nil {
		log.Printf("acme.sh install-cert failed: %v\n%s", e, out)
		return nil, errors.New("证书安装失败")
	}
	for _, f := range []string{c.Chain, c.Key} {
		_ = os.Chmod(f, 0640)
	}
	if e = checkPair(chk); e != nil {
		return nil, e
	}
	c.Domain = domains[0]
	return c, nil
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(lines[i]); t != "" {
			if len(t) > 160 {
				return t[len(t)-160:]
			}
			return t
		}
	}
	return ""
}

func gcCerts(c Config) {
	entries, err := os.ReadDir("certs")
	if err != nil {
		return
	}
	keep := map[string]bool{}
	if c.Domain != "" {
		keep["dns-"+strings.ToLower(c.Domain)] = true
	}
	for _, p := range []string{c.Chain, c.Key} {
		if p != "" {
			keep[filepath.Base(filepath.Dir(p))] = true
		}
	}
	cutoff := time.Now().Add(-10 * time.Minute)
	for _, ent := range entries {
		if !ent.IsDir() || keep[ent.Name()] || !match("[a-f0-9]{48}", ent.Name()) {
			continue
		}
		if info, err := ent.Info(); err == nil && info.ModTime().Before(cutoff) {
			_ = os.RemoveAll(filepath.Join("certs", ent.Name()))
		}
	}
}

func cmdCode(e error) int {
	if x, ok := e.(*exec.ExitError); ok {
		return x.ExitCode()
	}
	return -1
}
