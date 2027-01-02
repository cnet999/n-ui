package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type panelAccess struct {
	addr, host, proxy, cert, key  string
	httpIP, allowHTTP, trustProxy bool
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
		addr:       os.Getenv("NAVIE_ADDR"),
		host:       os.Getenv("NAVIE_HOST"),
		proxy:      os.Getenv("NAVIE_PROXY_HOST"),
		cert:       os.Getenv("NAVIE_TLS"),
		key:        os.Getenv("NAVIE_KEY"),
		httpIP:     os.Getenv("NAVIE_HTTP_IP") == "1",
		allowHTTP:  os.Getenv("NAVIE_ALLOW_HTTP") == "1",
		trustProxy: os.Getenv("NAVIE_TRUST_PROXY") == "1",
	}
	if a.addr == "" {
		a.addr = "127.0.0.1:7891"
	}
	return a
}

func (a panelAccess) loopback() bool {
	h, _, err := net.SplitHostPort(a.addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && ip.IsLoopback()
}

func (a panelAccess) label() string {
	switch {
	case a.cert != "":
		return "HTTPS 直连"
	case a.loopback() && a.proxy != "":
		return "本机监听 · HTTPS 反代"
	case a.loopback():
		return "本机监听"
	case a.httpIP:
		return "IP 直连 · HTTP 明文"
	default:
		return "开放监听 · HTTP 明文"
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
	if a.allowHTTP {
		fmt.Fprintln(&b, "NAVIE_ALLOW_HTTP=1")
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

func validListenIP(s string) (netip.Addr, bool) {
	trimmed := strings.Trim(strings.TrimSpace(s), "[]")
	if trimmed == "" {
		trimmed = "0.0.0.0"
	}
	ip, err := netip.ParseAddr(trimmed)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.IsMulticast() {
		return netip.Addr{}, false
	}
	return ip, true
}

func validPort(s string, min int) bool {
	n, e := strconv.Atoi(s)
	return e == nil && n >= min && n <= 65535 && strconv.Itoa(n) == s
}

func validEnvCertPath(f string) bool {
	return strings.HasPrefix(f, "/") &&
		!strings.ContainsAny(f, " \t\r\n\x00\\'\"") &&
		filepath.ToSlash(filepath.Clean(f)) == f &&
		match("[][A-Za-z0-9_~./:-]+", f)
}

// Permits loopback HTTP, explicit allowHTTP (3x-ui open HTTP mode), legacy httpIP mode, or TLS HTTPS.
func (a panelAccess) transport(preflight bool) (*tls.Config, error) {
	h, p, e := net.SplitHostPort(a.addr)
	if e != nil || !validPort(p, 1) {
		return nil, errors.New("面板监听地址或端口无效")
	}
	if h != "" {
		if _, ok := validListenIP(h); !ok {
			return nil, errors.New("面板监听 IP 地址无效")
		}
	}
	if a.httpIP {
		if !directIP(h) || !directIP(a.host) || a.proxy != "" || a.cert != "" || a.key != "" {
			return nil, errors.New("IP 直连需要明确指定服务器 IP 和访问 IP，不能使用通配地址或混用 TLS")
		}
		return nil, nil
	}
	if a.cert == "" && a.key == "" {
		if a.loopback() || a.allowHTTP {
			return nil, nil
		}
		return nil, errors.New("非回环地址需要配置 HTTPS 证书链和私钥，或显式开启 HTTP 开放监听")
	}
	if a.cert == "" || a.key == "" {
		return nil, errors.New("HTTPS 需要同时提供证书链和私钥")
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
		if a.host != "" {
			if e = leaf.VerifyHostname(a.host); e != nil {
				return nil, fmt.Errorf("证书与访问域名/IP (%s) 不匹配：%w", a.host, e)
			}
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
	seen := map[string]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		if n, ok := addr.(*net.IPNet); ok {
			s := n.IP.String()
			if directIP(s) && !seen[s] {
				seen[s] = true
				ips = append(ips, s)
			}
		}
	}
	return ips
}

type PanelAccessView struct {
	ListenIP     string   `json:"listenIP"`
	ListenPort   int      `json:"listenPort"`
	HTTPS        bool     `json:"https"`
	CertPath     string   `json:"certPath"`
	KeyPath      string   `json:"keyPath"`
	Domain       string   `json:"domain"`
	TrustProxy   bool     `json:"trustProxy"`
	InterfaceIPs []string `json:"interfaceIPs"`
	CanRestart   bool     `json:"canRestart"`
}

func currentPanelAccessView() PanelAccessView {
	a := accessFromEnv()
	h, pStr, err := net.SplitHostPort(a.addr)
	if err != nil {
		h, pStr = "127.0.0.1", "7891"
	}
	h = strings.Trim(h, "[]")
	if h == "" {
		h = "0.0.0.0"
	}
	port, _ := strconv.Atoi(pStr)
	if port <= 0 {
		port = 7891
	}
	dom := a.host
	if a.loopback() && a.proxy != "" {
		dom = a.proxy
	}
	if a.httpIP && dom == h {
		// Legacy httpIP stored visit IP == bind IP; leave domain filter blank unless distinct.
		dom = ""
	}
	ips := menuIPs()
	if ips == nil {
		ips = []string{}
	}
	return PanelAccessView{
		ListenIP:     h,
		ListenPort:   port,
		HTTPS:        a.cert != "" && a.key != "",
		CertPath:     a.cert,
		KeyPath:      a.key,
		Domain:       dom,
		TrustProxy:   a.trustProxy,
		InterfaceIPs: ips,
		CanRestart:   runtime.GOOS == "linux",
	}
}

type WebAccessInput struct {
	ListenIP   string `json:"ListenIP"`
	ListenPort int    `json:"ListenPort"`
	CertPath   string `json:"CertPath"`
	KeyPath    string `json:"KeyPath"`
	Domain     string `json:"Domain"`
	TrustProxy bool   `json:"TrustProxy"`
}

func buildWebPanelAccess(in WebAccessInput, corePort int) (panelAccess, error) {
	var next panelAccess
	ip, ok := validListenIP(in.ListenIP)
	if !ok {
		return next, errors.New("请输入有效的监听 IP（如 0.0.0.0、127.0.0.1、:: 或本机网卡 IP）")
	}
	if in.ListenPort < 1024 || in.ListenPort > 65535 {
		return next, errors.New("面板监听端口须为 1024–65535")
	}
	if corePort > 0 && in.ListenPort == corePort {
		return next, fmt.Errorf("面板监听端口不能与当前服务端口 %d 相同", corePort)
	}
	next.addr = net.JoinHostPort(ip.String(), strconv.Itoa(in.ListenPort))
	next.trustProxy = in.TrustProxy

	certP := strings.TrimSpace(in.CertPath)
	keyP := strings.TrimSpace(in.KeyPath)
	if (certP == "") != (keyP == "") {
		return next, errors.New("配置面板 HTTPS 需同时填写证书链与私钥路径（留空则使用 HTTP）")
	}
	if certP != "" {
		if !validEnvCertPath(certP) || !validEnvCertPath(keyP) {
			return next, errors.New("证书和私钥需要不含空格或特殊字符的 Linux 绝对路径")
		}
		next.cert = certP
		next.key = keyP
	} else if !next.loopback() {
		next.allowHTTP = true
	}

	dom := strings.TrimSpace(in.Domain)
	if dom != "" {
		if next.loopback() && next.cert == "" {
			authHost, err := proxyAuthority(dom)
			if err != nil {
				return next, err
			}
			next.proxy = authHost
		} else {
			lower := strings.ToLower(dom)
			if !domain(lower) && !directIP(lower) {
				return next, errors.New("允许访问的域名或 IP 格式无效（留空则不限制）")
			}
			if parsed, err := netip.ParseAddr(lower); err == nil {
				next.host = parsed.String()
			} else {
				next.host = lower
			}
		}
	}

	if _, err := next.transport(true); err != nil {
		return next, err
	}
	return next, nil
}

func preflightPanelBind(nextAddr string) error {
	cur := accessFromEnv()
	if nextAddr == cur.addr {
		return nil
	}
	nextH, nextP, err := net.SplitHostPort(nextAddr)
	if err != nil {
		return errors.New("监听地址格式无效")
	}
	_, curP, _ := net.SplitHostPort(cur.addr)
	probeAddr := nextAddr
	if nextP == curP {
		// Same port as the running panel listener: verify the target IP belongs to a local interface.
		probeAddr = net.JoinHostPort(nextH, "0")
	}
	ln, err := net.Listen("tcp", probeAddr)
	if err != nil {
		if nextP == curP {
			return fmt.Errorf("监听 IP %s 在本机不可用：%v", nextH, err)
		}
		return fmt.Errorf("无法绑定 %s（端口可能已被占用或 IP 非本机网卡）：%v", nextAddr, err)
	}
	_ = ln.Close()
	return nil
}

func uploadPanelCert(r *http.Request) (map[string]string, error) {
	var in struct {
		Chain string
		Key   string
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&in); err != nil {
		return nil, readLimitedError(err)
	}
	chainBytes := []byte(strings.TrimSpace(in.Chain) + "\n")
	keyBytes := []byte(strings.TrimSpace(in.Key) + "\n")
	kp, err := tls.X509KeyPair(chainBytes, keyBytes)
	if err != nil || len(kp.Certificate) == 0 {
		return nil, errors.New("面板证书链与私钥不匹配或格式无效")
	}
	leaf, err := x509.ParseCertificate(kp.Certificate[0])
	if err != nil {
		return nil, errors.New("解析面板证书失败")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, errors.New("上传的面板证书不在有效期内")
	}
	dir := "certs/panel"
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	relChain := filepath.Join(dir, "fullchain.pem")
	relKey := filepath.Join(dir, "key.pem")
	if err := atomic(relChain, chainBytes, 0600); err != nil {
		return nil, err
	}
	if err := atomic(relKey, keyBytes, 0600); err != nil {
		return nil, err
	}
	absChain, err := filepath.Abs(relChain)
	if err != nil {
		absChain = "/var/lib/navie/certs/panel/fullchain.pem"
	}
	absKey, err := filepath.Abs(relKey)
	if err != nil {
		absKey = "/var/lib/navie/certs/panel/key.pem"
	}
	return map[string]string{
		"CertPath": filepath.ToSlash(absChain),
		"KeyPath":  filepath.ToSlash(absKey),
	}, nil
}

func applyWebPanelAccess(r *http.Request) (map[string]any, error) {
	var in WebAccessInput
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&in); err != nil {
		return nil, errors.New("参数格式无效")
	}
	corePort := 0
	if c, err := current(); err == nil && c.Domain != "" {
		corePort = c.Port
	}
	next, err := buildWebPanelAccess(in, corePort)
	if err != nil {
		return nil, err
	}
	if err := preflightPanelBind(next.addr); err != nil {
		return nil, err
	}
	if err := atomic(".next-panel.env", []byte(next.environment()), 0600); err != nil {
		return nil, err
	}
	if runtime.GOOS != "linux" {
		_ = os.Remove(".next-panel.env")
		return nil, errors.New("当前为非 Linux systemd 环境，监听预检已通过，实际重启切换需在 Linux 服务器运行")
	}
	if _, err := maintExec(15*time.Second, "schedule-access"); err != nil {
		_ = os.Remove(".next-panel.env")
		return nil, fmt.Errorf("提交面板监听切换失败：%w", err)
	}
	h, pStr, _ := net.SplitHostPort(next.addr)
	port, _ := strconv.Atoi(pStr)
	scheme := "http"
	if next.cert != "" {
		scheme = "https"
	}
	return map[string]any{
		"ok":         true,
		"restarting": true,
		"addr":       next.addr,
		"listenIP":   strings.Trim(h, "[]"),
		"listenPort": port,
		"scheme":     scheme,
		"panelPath":  currentCookiePath(),
	}, nil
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
			fmt.Fprintln(out, "\n请选择管理面板的访问方式（不修改服务端口，登录后也可在网页「面板设置」随时修改）")
			def := "1"
			if len(args) == 0 {
				fmt.Fprintln(out, "  0  保留当前配置")
				def = "0"
			}
			fmt.Fprintln(out, "  1  127.0.0.1  本机、SSH 隧道、同机 Lucky 反代或 Cloudflare Tunnel（推荐）")
			fmt.Fprintln(out, "  2  IP 直连    指定网卡 IP 与访问 IP（HTTP 明文，适合隔离内网）")
			fmt.Fprintln(out, "  3  HTTPS      使用已有证书，通过域名或 IP 访问")
			fmt.Fprintln(out, "  4  开放端口   0.0.0.0 / :: 监听全部网卡（HTTP 明文，同 3x-ui 默认方式）")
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
				choice = []string{"public", ask("面板端口", "9443"), ask("访问域名或 IP（可选，留空不限制 Host）", ""),
					ask("证书链 PEM 路径", "/etc/navie/panel/fullchain.pem"), ask("私钥 PEM 路径", "/etc/navie/panel/key.pem")}
			case "4":
				ip := ask("监听 IP（0.0.0.0 或 ::）", "0.0.0.0")
				port := ask("面板端口", "7891")
				choice = []string{"open", ip, port}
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
		if a.httpIP || a.allowHTTP {
			fmt.Fprintf(out, "警告：%s 上的管理员口令和会话通过 HTTP 明文传输。公网建议配置 HTTPS 或反代。\n", a.addr)
			if ask("确认使用明文请输入 HTTP，其他输入取消", "") != "HTTP" {
				if !interactive || interrupted {
					return empty, errors.New("已取消 HTTP 明文监听")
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
			return a, errors.New("参数错误，请使用 sudo naive local [端口] [trust]")
		}
		a.addr = "127.0.0.1:" + port
	case args[0] == "proxy" && len(args) >= 2 && len(args) <= 4:
		if len(args) >= 3 && args[2] != "trust" {
			port = args[2]
		}
		if (len(args) == 3 && args[2] == "trust") || (len(args) == 4 && args[3] == "trust") {
			a.trustProxy = true
		} else if len(args) == 4 {
			return a, errors.New("参数错误，请使用 sudo naive proxy 域名[:端口] [本机端口] [trust]")
		}
		authority, e := proxyAuthority(args[1])
		if e != nil {
			return a, e
		}
		a.addr = "127.0.0.1:" + port
		a.proxy = authority
	case args[0] == "open" && len(args) >= 1 && len(args) <= 3:
		bindIP := "0.0.0.0"
		if len(args) >= 2 {
			bindIP = args[1]
		}
		if len(args) == 3 {
			port = args[2]
		}
		ip, ok := validListenIP(bindIP)
		if !ok {
			return a, errors.New("监听 IP 无效")
		}
		a.addr = net.JoinHostPort(ip.String(), port)
		if !a.loopback() {
			a.allowHTTP = true
		}
	case args[0] == "ip" && len(args) >= 2 && len(args) <= 4:
		if len(args) >= 3 {
			port = args[2]
		}
		if !directIP(args[1]) {
			return a, errors.New("请输入具体的网卡 IP（如需监听 0.0.0.0 请用 sudo naive open）")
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
		a.host = strings.ToLower(strings.TrimSpace(args[2]))
		if a.host != "" && !domain(a.host) && !directIP(a.host) {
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
			if !validEnvCertPath(f) {
				return a, errors.New("证书和私钥需要不含空格的绝对路径")
			}
		}
	default:
		return a, errors.New("参数错误，请使用 sudo naive access")
	}
	if !validPort(port, 1024) {
		return a, errors.New("面板端口应为 1024 至 65535")
	}
	return a, nil
}
