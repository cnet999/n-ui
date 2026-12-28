package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type panelAccess struct {
	addr, host, proxy, cert, key string
	httpIP, trustProxy           bool
}

type certReloader struct {
	certPath, keyPath string
	mu                sync.RWMutex
	pair              *tls.Certificate
	certMod, keyMod   time.Time
	lastCheck         time.Time
	checkInterval     time.Duration
}

func newCertReloader(certPath, keyPath string) (*certReloader, error) {
	r := &certReloader{certPath: certPath, keyPath: keyPath, checkInterval: 5 * time.Second}
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) reload() error {
	cs, err := os.Stat(r.certPath)
	if err != nil {
		return err
	}
	ks, err := os.Stat(r.keyPath)
	if err != nil {
		return err
	}
	pair, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return err
	}
	r.pair = &pair
	r.certMod = cs.ModTime()
	r.keyMod = ks.ModTime()
	r.lastCheck = time.Now()
	return nil
}

func (r *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.RLock()
	if time.Since(r.lastCheck) < r.checkInterval && r.pair != nil {
		p := r.pair
		r.mu.RUnlock()
		return p, nil
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.lastCheck) < r.checkInterval && r.pair != nil {
		return r.pair, nil
	}
	r.lastCheck = time.Now()
	cs, e1 := os.Stat(r.certPath)
	ks, e2 := os.Stat(r.keyPath)
	if e1 == nil && e2 == nil && (!cs.ModTime().Equal(r.certMod) || !ks.ModTime().Equal(r.keyMod)) {
		if pair, err := tls.LoadX509KeyPair(r.certPath, r.keyPath); err == nil {
			r.pair = &pair
			r.certMod = cs.ModTime()
			r.keyMod = ks.ModTime()
		}
	}
	return r.pair, nil
}

func accessFromEnv() panelAccess {
	a := panelAccess{
		addr: os.Getenv("NAVIE_ADDR"), host: os.Getenv("NAVIE_HOST"),
		proxy: os.Getenv("NAVIE_PROXY_HOST"), cert: os.Getenv("NAVIE_TLS"),
		key: os.Getenv("NAVIE_KEY"), httpIP: os.Getenv("NAVIE_HTTP_IP") == "1",
		trustProxy: os.Getenv("NAVIE_TRUST_PROXY") == "1",
	}
	if a.addr == "" {
		a.addr = "127.0.0.1:7891"
	}
	return a
}

func (a panelAccess) loopback() bool {
	h, _, _ := net.SplitHostPort(a.addr)
	return net.ParseIP(h).IsLoopback()
}

func (a panelAccess) label() string {
	switch {
	case a.cert != "":
		return "HTTPS 直连"
	case a.httpIP:
		return "IP 直连 · HTTP 明文"
	case a.proxy != "":
		return "本机监听 · HTTPS 反代"
	default:
		return "本机监听"
	}
}

func (a panelAccess) environment() string {
	var b strings.Builder
	fmt.Fprintln(&b, "NAVIE_ADDR="+a.addr)
	if a.host != "" {
		fmt.Fprintln(&b, "NAVIE_HOST="+a.host)
	}
	if a.proxy != "" {
		fmt.Fprintln(&b, "NAVIE_PROXY_HOST="+a.proxy)
	}
	if a.trustProxy {
		fmt.Fprintln(&b, "NAVIE_TRUST_PROXY=1")
	}
	if a.httpIP {
		fmt.Fprintln(&b, "NAVIE_HTTP_IP=1")
	}
	if a.cert != "" {
		fmt.Fprintln(&b, "NAVIE_TLS="+a.cert)
		fmt.Fprintln(&b, "NAVIE_KEY="+a.key)
	}
	return b.String()
}

func directIP(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Zone() == "" && !ip.Is4In6() && ip.IsGlobalUnicast()
}

func validPort(s string, min int) bool {
	n, e := strconv.Atoi(s)
	return e == nil && n >= min && n <= 65535 && strconv.Itoa(n) == s
}

// Only the explicit IP mode permits unencrypted HTTP on a non-loopback interface.
func (a panelAccess) transport(preflight bool) (*tls.Config, error) {
	h, p, e := net.SplitHostPort(a.addr)
	if e != nil || !validPort(p, 1) {
		return nil, errors.New("面板监听地址或端口无效")
	}
	if a.httpIP {
		if !directIP(h) || !directIP(a.host) || a.proxy != "" || a.cert != "" || a.key != "" {
			return nil, errors.New("IP 直连需要明确指定服务器 IP 和访问 IP，不能使用通配地址或混用 TLS")
		}
		return nil, nil
	}
	if a.loopback() && a.cert == "" && a.key == "" {
		return nil, nil
	}
	if a.cert == "" || a.key == "" {
		return nil, errors.New("HTTPS 需要证书链和私钥")
	}
	reloader, e := newCertReloader(a.cert, a.key)
	if e != nil {
		return nil, fmt.Errorf("加载证书失败，请检查文件、配对和 navie 读取权限：%w", e)
	}
	if preflight {
		leaf, e := x509.ParseCertificate(reloader.pair.Certificate[0])
		if e != nil {
			return nil, e
		}
		now := time.Now()
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return nil, errors.New("证书未生效或已过期")
		}
		if e = leaf.VerifyHostname(a.host); e != nil {
			return nil, fmt.Errorf("证书与访问地址不匹配：%w", e)
		}
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: reloader.get}, nil
}

func proxyAuthority(s string) (string, error) {
	host, port := s, "443"
	if strings.Contains(s, ":") {
		var e error
		host, port, e = net.SplitHostPort(s)
		if e != nil {
			return "", errors.New("反代地址应为域名或域名:端口，不含协议和路径")
		}
	}
	host = strings.ToLower(host)
	if !(domain(host) || directIP(host)) || !validPort(port, 1) {
		return "", errors.New("反代域名或外部端口无效")
	}
	if port == "443" && !strings.Contains(host, ":") {
		return host, nil
	}
	return net.JoinHostPort(host, port), nil
}

func menuIPs() []string {
	var ips []string
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		if n, ok := addr.(*net.IPNet); ok && directIP(n.IP.String()) {
			ips = append(ips, n.IP.String())
		}
	}
	return ips
}

func accessCommand(args []string, in io.Reader, out io.Writer) (panelAccess, error) {
	var empty panelAccess
	sc := bufio.NewScanner(in)
	interrupted := false
	ask := func(label, def string) string {
		if interrupted {
			return ""
		}
		fmt.Fprint(out, label)
		if def != "" {
			fmt.Fprintf(out, " [%s]", def)
		}
		fmt.Fprint(out, " > ")
		if !sc.Scan() {
			interrupted = true
			return ""
		}
		if value := strings.TrimSpace(sc.Text()); value != "" {
			return value
		}
		return def
	}
	interactive := len(args) == 0 || args[0] == "new"
	for {
		var a panelAccess
		choice := args
		if interactive {
			fmt.Fprintln(out, "\n请选择 navie 管理面板的访问方式（不修改代理服务端口）")
			def := "1"
			if len(args) == 0 {
				fmt.Fprintln(out, "  0  保留当前配置")
				def = "0"
			}
			fmt.Fprintln(out, "  1  127.0.0.1  本机、SSH 隧道、同机 Lucky 反代或 Cloudflare Tunnel（推荐）")
			fmt.Fprintln(out, "  2  IP 直连    HTTP 明文，仅适合受信任的隔离网络")
			fmt.Fprintln(out, "  3  HTTPS      使用已有证书，通过域名或 IP 访问")
			switch ask("选择", def) {
			case "0":
				if len(args) == 0 {
					return empty, nil
				}
				continue
			case "1":
				port := ask("本机端口", "7891")
				host := ask("可选：仅限制特定外部域名[:端口]访问时填写；SSH / Lucky / Cloudflare Tunnel 直接回车即可", "")
				choice = []string{"local", port}
				if host != "" {
					choice = []string{"proxy", host, port}
				}
			case "2":
				ips := menuIPs()
				dbind := ""
				if len(ips) > 0 {
					fmt.Fprintln(out, "本机可选 IP：", strings.Join(ips, "  "))
					dbind = ips[0]
				}
				ip := ask("服务器网卡 IP", dbind)
				visit := ask("浏览器访问 IP（有 NAT 映射时可不同）", ip)
				port := ask("面板端口", "7891")
				choice = []string{"ip", ip, port, visit}
			case "3":
				choice = []string{"public", ask("面板端口", "9443"), ask("访问域名或 IP（不含协议、端口和路径）", ""),
					ask("证书链 PEM 路径", "/etc/navie/panel/fullchain.pem"), ask("私钥 PEM 路径", "/etc/navie/panel/key.pem")}
			default:
				if interrupted {
					return empty, io.ErrUnexpectedEOF
				}
				fmt.Fprintln(out, "请选择菜单中的数字。")
				continue
			}
		}
		if interrupted {
			return empty, io.ErrUnexpectedEOF
		}
		// Reuse the same validation for menu input and the existing CLI shortcuts.
		a, err := parseAccess(choice)
		if err == nil {
			_, err = a.transport(true)
		}
		if err != nil {
			if !interactive {
				return empty, err
			}
			fmt.Fprintln(out, "未更改配置：", err)
			continue
		}
		if a.httpIP {
			fmt.Fprintf(out, "警告：%s 上的管理员口令和会话通过 HTTP 明文传输。公网请选 HTTPS。\n", a.addr)
			if ask("确认使用明文请输入 HTTP，其他输入取消", "") != "HTTP" {
				if !interactive || interrupted {
					return empty, errors.New("已取消 IP 直连")
				}
				continue
			}
		}
		return a, nil
	}
}

func parseAccess(args []string) (panelAccess, error) {
	var a panelAccess
	if len(args) == 0 {
		return a, errors.New("缺少访问方式")
	}
	port := "7891"
	switch {
	case args[0] == "local" && len(args) <= 3:
		if len(args) >= 2 && args[1] != "trust" {
			port = args[1]
		}
		if (len(args) == 2 && args[1] == "trust") || (len(args) == 3 && args[2] == "trust") {
			a.trustProxy = true
		} else if len(args) == 3 {
			return a, errors.New("参数错误，请使用 sudo navie local [端口] [trust]")
		}
		a.addr = "127.0.0.1:" + port
	case args[0] == "proxy" && len(args) >= 2 && len(args) <= 4:
		if len(args) >= 3 && args[2] != "trust" {
			port = args[2]
		}
		if (len(args) == 3 && args[2] == "trust") || (len(args) == 4 && args[3] == "trust") {
			a.trustProxy = true
		} else if len(args) == 4 {
			return a, errors.New("参数错误，请使用 sudo navie proxy 域名[:端口] [本机端口] [trust]")
		}
		authority, e := proxyAuthority(args[1])
		if e != nil {
			return a, e
		}
		a.addr = "127.0.0.1:" + port
		a.proxy = authority
	case args[0] == "ip" && len(args) >= 2 && len(args) <= 4:
		if len(args) >= 3 {
			port = args[2]
		}
		if !directIP(args[1]) {
			return a, errors.New("请输入具体的网卡 IP")
		}
		a.httpIP = true
		a.host = args[1]
		if len(args) == 4 {
			a.host = args[3]
		}
		if !directIP(a.host) {
			return a, errors.New("访问 IP 无效")
		}
		a.host = net.ParseIP(a.host).String()
		a.addr = net.JoinHostPort(args[1], port)
	case args[0] == "public" && len(args) == 5:
		port = args[1]
		a.host = strings.ToLower(args[2])
		if !domain(a.host) && !directIP(a.host) {
			return a, errors.New("HTTPS 域名或 IP 无效")
		}
		a.addr = "0.0.0.0:" + port
		if strings.Contains(a.host, ":") {
			a.host = net.ParseIP(a.host).String()
			a.addr = "[::]:" + port
		}
		a.cert, a.key = args[3], args[4]
		for _, f := range []string{a.cert, a.key} {
			// Values are written unquoted to systemd's EnvironmentFile.
			if !strings.HasPrefix(f, "/") || strings.ContainsAny(f, " \t\r\n\x00\\'\"") || filepath.ToSlash(filepath.Clean(f)) != f {
				return a, errors.New("证书和私钥需要不含空格的绝对路径")
			}
		}
	default:
		return a, errors.New("参数错误，请使用 sudo navie access")
	}
	if !validPort(port, 1024) {
		return a, errors.New("面板端口应为 1024 至 65535")
	}
	return a, nil
}
