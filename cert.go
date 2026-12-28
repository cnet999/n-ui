package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func renewalLog() string {
	b, _ := os.ReadFile("renewal.log")
	if len(b) > 2048 {
		b = b[len(b)-2048:]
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
	return crt.VerifyHostname(c.Domain)
}
func expiry(c Config) string {
	if c.Cert == "file" {
		if x, e := pair(c); e == nil {
			return x.NotAfter.Format(time.DateOnly)
		}
	}
	if c.Domain != "" && running() {
		conn, e := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", "127.0.0.1:"+strconv.Itoa(c.Port), &tls.Config{ServerName: c.Domain})
		if e == nil {
			defer conn.Close()
			return conn.ConnectionState().PeerCertificates[0].NotAfter.Format(time.DateOnly)
		}
	}
	return ""
}
func paths() (Config, error) {
	dir := "/var/lib/navie/certs/" + token()
	e := os.MkdirAll(dir, 0750)
	return Config{Chain: dir + "/fullchain.pem", Key: dir + "/key.pem"}, e
}
func certificate(r *http.Request) (any, error) {
	var in struct{ Domain, Chain, Key string }
	if json.NewDecoder(r.Body).Decode(&in) != nil || !domain(in.Domain) {
		return nil, errors.New("请先填写域名")
	}
	c, e := paths()
	if e != nil {
		return nil, e
	}
	c.Domain = in.Domain
	if e = atomic(c.Chain, []byte(in.Chain), 0640); e == nil {
		e = atomic(c.Key, []byte(in.Key), 0640)
	}
	if e == nil {
		e = checkPair(c)
	}
	if e != nil {
		os.RemoveAll(filepath.Dir(c.Key))
		return nil, e
	}
	return c, nil
}
func issue(r *http.Request) (any, error) {
	var in struct {
		Domain, Provider, Email string
		Wildcard                bool
		Credentials             map[string]string
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil || !domain(in.Domain) || !match("[a-z0-9_]+", in.Provider) || !strings.Contains(in.Email, "@") || strings.HasPrefix(in.Email, "-") {
		return nil, errors.New("请检查域名、邮箱和服务商")
	}
	home := "/var/lib/navie/.acme.sh"
	plugin := "dns_" + in.Provider
	data, e := os.ReadFile(home + "/dnsapi/" + plugin + ".sh")
	if e != nil {
		return nil, errors.New("请先安装 acme.sh 并确认 DNS 插件可用")
	}
	env := os.Environ()
	for k, v := range in.Credentials {
		if v == "" {
			continue
		}
		if !match("[A-Za-z][A-Za-z0-9]+_[a-zA-Z0-9_]+", k) || strings.HasPrefix(k, "LD_") || !strings.Contains(string(data), "\n "+k+" ") {
			return nil, errors.New("参数须与 DNS 插件 Options 声明一致")
		}
		env = append(env, k+"="+v)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	run := func(args ...string) error {
		cmd := exec.CommandContext(ctx, home+"/acme.sh", append([]string{"--home", home, "--server", "letsencrypt"}, args...)...)
		cmd.Env = env
		return cmd.Run()
	}
	args := []string{"--issue", "--dns", plugin, "--accountemail", in.Email, "-d", in.Domain, "--keylength", "ec-256"}
	if in.Wildcard {
		args = append(args, "-d", "*."+in.Domain)
	}
	if e = run(args...); e != nil && cmdCode(e) != 2 {
		return nil, errors.New("签发失败，请核对 DNS 凭据、域名和解析权限")
	}
	c, e := paths()
	if e != nil {
		return nil, e
	}
	c.Domain = in.Domain
	for _, f := range []string{c.Chain, c.Key} {
		if e = atomic(f, nil, 0640); e != nil {
			return nil, e
		}
	}
	if run("--install-cert", "-d", c.Domain, "--ecc", "--fullchain-file", c.Chain, "--key-file", c.Key, "--reloadcmd", "/usr/local/lib/navie/renew") != nil {
		return nil, errors.New("证书安装失败")
	}
	if e = checkPair(c); e != nil {
		return nil, e
	}
	return c, nil
}
func cmdCode(e error) int {
	if x, ok := e.(*exec.ExitError); ok {
		return x.ExitCode()
	}
	return -1
}
