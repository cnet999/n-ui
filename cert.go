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
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	expiryMu       sync.Mutex
	expiryCacheKey string
	expiryCacheVal string
	expiryCacheExp time.Time
)

var maintExec = runMaint
var renewTimerActive = checkRenewTimerActive

func runMaint(timeout time.Duration, args ...string) (string, error) {
	if runtime.GOOS != "linux" {
		return "", errors.New("需要 Linux systemd 运行环境")
	}
	full := append([]string{"-n", "/usr/local/lib/navie/maint"}, args...)
	return command(timeout, "sudo", full...)
}

func checkRenewTimerActive() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	_, e := command(3*time.Second, "systemctl", "is-active", "--quiet", "navie-renew.timer")
	return e == nil
}

func isDNSCertPath(p string) bool {
	s := filepath.ToSlash(strings.TrimSpace(p))
	return strings.Contains(s, "/certs/dns-")
}

func certPathExists(p string) bool {
	if p == "" {
		return false
	}
	if exists(p) {
		return true
	}
	rel := strings.TrimPrefix(filepath.ToSlash(p), "/var/lib/navie/")
	return rel != p && exists(rel)
}

func hasManagedDNSCerts() bool {
	if db != nil {
		rawCfg, _ := get("config")
		if strings.TrimSpace(rawCfg) != "" {
			if c, err := current(); err == nil && c.Cert == "file" && isDNSCertPath(c.Chain) && certPathExists(c.Chain) {
				return true
			}
			if d, err := loadDraft(); err == nil && d != nil && d.Config.Cert == "file" && isDNSCertPath(d.Config.Chain) {
				return true
			}
			if t := getTask(); t != nil && t.Op == "dns" && t.Running {
				return true
			}
			return false
		}
		if d, err := loadDraft(); err == nil && d != nil && d.Config.Cert == "file" && isDNSCertPath(d.Config.Chain) {
			return true
		}
	}
	matches, _ := filepath.Glob("certs/dns-*/fullchain.pem")
	return len(matches) > 0
}

func setRenewTimer(enable bool) {
	op := "renew-disable"
	if enable {
		op = "renew-enable"
	}
	_, _ = maintExec(15*time.Second, op)
}

func syncRenewTimer() {
	setRenewTimer(hasManagedDNSCerts())
}

func invalidateExpiryCache() {
	expiryMu.Lock()
	expiryCacheKey = ""
	expiryCacheVal = ""
	expiryCacheExp = time.Time{}
	expiryMu.Unlock()
}

func renewalLog() string {
	_ = pruneRenewalLog(getLogRetentionDays(), time.Now())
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
		cacheKey := fmt.Sprintf("%d|%s|%s|%s|%s", c.Port, c.Cert, c.TLSMin, c.Chain, strings.Join(domains, ","))
		now := time.Now()
		expiryMu.Lock()
		if cacheKey == expiryCacheKey && now.Before(expiryCacheExp) {
			val := expiryCacheVal
			expiryMu.Unlock()
			return val
		}
		expiryMu.Unlock()

		addr := "127.0.0.1:" + strconv.Itoa(c.Port)
		times := make([]time.Time, len(domains))
		var wg sync.WaitGroup
		for i, d := range domains {
			wg.Add(1)
			go func(idx int, host string) {
				defer wg.Done()
				conn, e := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, probeTLSConfigForHost(c, host))
				if e == nil {
					if certs := conn.ConnectionState().PeerCertificates; len(certs) > 0 {
						times[idx] = certs[0].NotAfter
					}
					conn.Close()
				}
			}(i, d)
		}
		wg.Wait()

		var earliest time.Time
		for _, t := range times {
			if !t.IsZero() && (earliest.IsZero() || t.Before(earliest)) {
				earliest = t
			}
		}
		val := ""
		ttl := 5 * time.Second
		if !earliest.IsZero() {
			val = earliest.Format(time.DateOnly)
			ttl = 15 * time.Second
		}
		expiryMu.Lock()
		expiryCacheKey = cacheKey
		expiryCacheVal = val
		expiryCacheExp = time.Now().Add(ttl)
		expiryMu.Unlock()
		return val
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
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, maxErr
		}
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

var reSavedAcmeSecret = regexp.MustCompile(`(SAVED_[A-Za-z0-9_]+\s*=\s*)('[^']*'|"[^"]*"|\S+)`)

func sanitizeOutput(out string, creds map[string]string) string {
	s := reSavedAcmeSecret.ReplaceAllString(out, "${1}'***'")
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

type dnsCertResult struct {
	Domain  string   `json:"Domain"`
	Domains []string `json:"Domains,omitempty"`
	Chain   string   `json:"Chain"`
	Key     string   `json:"Key"`
}

var acmeHome = "/var/lib/navie/.acme.sh"

func wildcardParent(d string) string {
	idx := strings.IndexByte(d, '.')
	if idx <= 0 || idx+1 >= len(d) {
		return ""
	}
	return "*." + d[idx+1:]
}

// buildACMESANs computes a conflict-free Let's Encrypt -d list across multiple domains.
// When wildcard is enabled, any explicit child domain (e.g. sub.example.com) already covered
// by a sibling/apex wildcard (*.example.com) in the same order is omitted so Let's Encrypt
// never rejects the order for wildcard overlap, while VerifyHostname still covers every domain.
func buildACMESANs(domains []string, wildcard bool) (mainDomain string, sans []string) {
	if len(domains) == 0 {
		return "", nil
	}
	if !wildcard {
		cp := append([]string(nil), domains...)
		return cp[0], cp
	}
	allWild := make(map[string]bool, len(domains))
	for _, d := range domains {
		allWild["*."+d] = true
	}
	wildSet := make(map[string]bool, len(domains))
	for _, d := range domains {
		w := "*." + d
		if allWild[wildcardParent(d)] {
			hasDirectChild := false
			for _, other := range domains {
				if wildcardParent(other) == w {
					hasDirectChild = true
					break
				}
			}
			if !hasDirectChild {
				continue
			}
		}
		wildSet[w] = true
	}
	seen := make(map[string]bool, len(domains)*2)
	for _, d := range domains {
		if !wildSet[wildcardParent(d)] && !seen[d] {
			seen[d] = true
			sans = append(sans, d)
		}
		w := "*." + d
		if wildSet[w] && !seen[w] {
			seen[w] = true
			sans = append(sans, w)
		}
	}
	// Ensure mainDomain (sans[0]) is a plain domain name so acme.sh directory naming is clean.
	for i, s := range sans {
		if !strings.HasPrefix(s, "*.") {
			if i > 0 {
				sans[0], sans[i] = sans[i], sans[0]
			}
			break
		}
	}
	return sans[0], sans
}

func cloudflareStaleKeys(cleaned map[string]string) []string {
	var stale []string
	if cleaned["CF_Account_ID"] == "" {
		stale = append(stale, "CF_Account_ID", "SAVED_CF_Account_ID")
	}
	if cleaned["CF_Zone_ID"] == "" {
		stale = append(stale, "CF_Zone_ID", "SAVED_CF_Zone_ID")
	}
	if cleaned["CF_Token"] != "" && cleaned["CF_Key"] == "" {
		stale = append(stale, "CF_Key", "SAVED_CF_Key", "CF_Email", "SAVED_CF_Email")
	}
	return stale
}

func filterEnvKeys(env, dropKeys []string) []string {
	if len(dropKeys) == 0 {
		return env
	}
	drop := make(map[string]bool, len(dropKeys))
	for _, k := range dropKeys {
		drop[k] = true
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if ok && drop[k] {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func scrubAcmeAccountConf(home string, dropKeys []string) error {
	if len(dropKeys) == 0 {
		return nil
	}
	confPath := filepath.Join(home, "account.conf")
	raw, err := os.ReadFile(confPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	drop := make(map[string]bool, len(dropKeys))
	for _, k := range dropKeys {
		drop[k] = true
	}
	lines := strings.Split(string(raw), "\n")
	kept := make([]string, 0, len(lines))
	changed := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		trimmed = strings.TrimPrefix(trimmed, "export ")
		trimmed = strings.TrimSpace(trimmed)
		k, _, hasEq := strings.Cut(trimmed, "=")
		if hasEq && drop[strings.TrimSpace(k)] {
			changed = true
			continue
		}
		kept = append(kept, line)
	}
	if !changed {
		return nil
	}
	return atomic(confPath, []byte(strings.Join(kept, "\n")), 0600)
}

func startDNS(r *http.Request) (any, error) {
	var in dnsReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, maxErr
		}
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
	var staleKeys []string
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
		staleKeys = cloudflareStaleKeys(cleaned)
		env = filterEnvKeys(env, staleKeys)
	}
	return startTask("dns", "正在通过 DNS 验证签发证书…", func(update func(string)) (any, error) {
		if len(staleKeys) > 0 {
			_ = scrubAcmeAccountConf(home, staleKeys)
		}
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
	mainDomain, sans := buildACMESANs(domains, in.Wildcard)
	buildIssueArgs := func(force bool) []string {
		args := []string{"--issue", "--dns", plugin, "--accountemail", in.Email}
		for _, s := range sans {
			args = append(args, "-d", s)
		}
		args = append(args, "--keylength", "ec-384")
		if force {
			args = append(args, "--force")
		}
		return args
	}

	out, e := run(buildIssueArgs(false)...)
	skipped := e != nil && cmdCode(e) == 2
	if e != nil && !skipped {
		log.Printf("acme.sh issue failed: %v\n%s", e, out)
		if out != "" {
			return nil, fmt.Errorf("签发失败：%s", lastLine(out))
		}
		return nil, errors.New("签发失败，请核对 DNS 凭据、域名和解析权限")
	}
	if update != nil {
		update("正在安装并校验签发的证书…")
	}
	c, e := dnsCertPaths(mainDomain)
	if e != nil {
		return nil, e
	}
	prevChain, hadChainErr := os.ReadFile(c.Chain)
	prevKey, hadKeyErr := os.ReadFile(c.Key)
	hadPrev := hadChainErr == nil && hadKeyErr == nil && len(prevChain) > 0 && len(prevKey) > 0
	restorePrev := func() {
		if hadPrev {
			_ = atomic(c.Chain, prevChain, 0640)
			_ = atomic(c.Key, prevKey, 0640)
		} else {
			_ = os.RemoveAll(filepath.Dir(c.Key))
		}
	}

	chk := buildDomainCheckConfig(domains, c.Chain, c.Key)
	installAndCheck := func() error {
		if err := os.MkdirAll(filepath.Dir(c.Key), 0750); err != nil {
			return err
		}
		for _, f := range []string{c.Chain, c.Key} {
			if !exists(f) {
				if err := atomic(f, nil, 0640); err != nil {
					return err
				}
			} else {
				_ = os.Chmod(f, 0640)
			}
		}
		if instOut, instErr := run("--install-cert", "-d", mainDomain, "--ecc", "--fullchain-file", c.Chain, "--key-file", c.Key, "--reloadcmd", "/usr/local/lib/navie/renew"); instErr != nil {
			log.Printf("acme.sh install-cert failed: %v\n%s", instErr, instOut)
			return errors.New("证书安装失败")
		}
		for _, f := range []string{c.Chain, c.Key} {
			_ = os.Chmod(f, 0640)
		}
		return checkPair(chk)
	}

	err := installAndCheck()
	if err != nil && skipped {
		if update != nil {
			update("检测到现有证书未覆盖全部域名，正在强制重新签发…")
		}
		if fOut, fErr := run(buildIssueArgs(true)...); fErr != nil {
			restorePrev()
			log.Printf("acme.sh forced issue failed: %v\n%s", fErr, fOut)
			if fOut != "" {
				return nil, fmt.Errorf("签发失败：%s", lastLine(fOut))
			}
			return nil, errors.New("签发失败，请核对 DNS 凭据、域名和解析权限")
		}
		err = installAndCheck()
	}
	if err != nil {
		restorePrev()
		return nil, err
	}
	invalidateExpiryCache()
	setRenewTimer(true)
	return dnsCertResult{
		Domain:  domains[0],
		Domains: domains,
		Chain:   c.Chain,
		Key:     c.Key,
	}, nil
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
	defer syncRenewTimer()
	entries, err := os.ReadDir("certs")
	if err != nil {
		return
	}
	keep := map[string]bool{"panel": true}
	protectCfg := func(cfg Config) {
		for _, d := range configDomains(cfg) {
			keep["dns-"+d] = true
		}
		for _, p := range []string{cfg.Chain, cfg.Key} {
			if p != "" {
				keep[filepath.Base(filepath.Dir(p))] = true
			}
		}
	}
	protectCfg(c)
	if d, dErr := loadDraft(); dErr == nil && d != nil {
		protectCfg(d.Config)
	}
	if t := getTask(); t != nil && t.Op == "dns" && t.Done && t.Error == "" {
		if res, ok := t.Result.(dnsCertResult); ok && res.Chain != "" {
			keep[filepath.Base(filepath.Dir(res.Chain))] = true
		}
	}
	cutoff := time.Now().Add(-10 * time.Minute)
	acmeBin := filepath.Join(acmeHome, "acme.sh")
	for _, ent := range entries {
		name := ent.Name()
		if !ent.IsDir() || keep[name] {
			continue
		}
		isUpload := match("[a-f0-9]{48}", name)
		retiredDomain := ""
		if strings.HasPrefix(name, "dns-") {
			if d := strings.TrimPrefix(name, "dns-"); domain(d) {
				retiredDomain = d
			}
		}
		if !isUpload && retiredDomain == "" {
			continue
		}
		if info, err := ent.Info(); err == nil && info.ModTime().Before(cutoff) {
			_ = os.RemoveAll(filepath.Join("certs", name))
			if retiredDomain != "" && exists(acmeBin) {
				_, _ = command(15*time.Second, acmeBin, "--home", acmeHome, "--remove", "-d", retiredDomain, "--ecc")
			}
		}
	}
}

func cmdCode(e error) int {
	if x, ok := e.(*exec.ExitError); ok {
		return x.ExitCode()
	}
	return -1
}
