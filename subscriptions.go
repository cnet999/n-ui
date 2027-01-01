package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Subscription URLs live outside the panel prefix so moving the admin UI does not break clients.
const subscriptionPrefix = "/s/"

type singboxLog struct {
	Level     string `json:"level"`
	Timestamp bool   `json:"timestamp"`
}

type singboxDNSServer struct {
	Tag    string `json:"tag"`
	Type   string `json:"type"`
	Server string `json:"server,omitempty"`
	Detour string `json:"detour,omitempty"`
}

type singboxDNS struct {
	Servers []singboxDNSServer `json:"servers"`
	Final   string             `json:"final"`
}

type singboxTunInbound struct {
	Type        string   `json:"type"`
	Tag         string   `json:"tag"`
	Address     []string `json:"address"`
	AutoRoute   bool     `json:"auto_route"`
	StrictRoute bool     `json:"strict_route"`
}

type singboxMixedInbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Listen     string `json:"listen"`
	ListenPort int    `json:"listen_port"`
}

type singboxSelectorOutbound struct {
	Type      string   `json:"type"`
	Tag       string   `json:"tag"`
	Outbounds []string `json:"outbounds"`
	Default   string   `json:"default"`
}

type singboxTLS struct {
	Enabled    bool   `json:"enabled"`
	ServerName string `json:"server_name"`
}

type singboxNaiveOutbound struct {
	Type                  string     `json:"type"`
	Tag                   string     `json:"tag"`
	Server                string     `json:"server"`
	ServerPort            int        `json:"server_port"`
	Username              string     `json:"username"`
	Password              string     `json:"password"`
	QUIC                  bool       `json:"quic,omitempty"`
	QUICCongestionControl string     `json:"quic_congestion_control,omitempty"`
	TLS                   singboxTLS `json:"tls"`
}

type singboxDirectOutbound struct {
	Type string `json:"type"`
	Tag  string `json:"tag"`
}

type singboxRouteRule struct {
	Action      string `json:"action,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	IPIsPrivate bool   `json:"ip_is_private,omitempty"`
	Outbound    string `json:"outbound,omitempty"`
}

type singboxDomainResolver struct {
	Server string `json:"server"`
}

type singboxRoute struct {
	Rules                 []singboxRouteRule    `json:"rules"`
	Final                 string                `json:"final"`
	AutoDetectInterface   bool                  `json:"auto_detect_interface"`
	DefaultDomainResolver singboxDomainResolver `json:"default_domain_resolver"`
}

type singboxDocument struct {
	Log       singboxLog   `json:"log"`
	DNS       singboxDNS   `json:"dns"`
	Inbounds  []any        `json:"inbounds"`
	Outbounds []any        `json:"outbounds"`
	Route     singboxRoute `json:"route"`
}

func subscriptionPath(id string, rotate bool) (string, error) {
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	// Use BEGIN IMMEDIATE so cross-process concurrent writers wait on PRAGMA busy_timeout
	// instead of hitting SQLITE_BUSY immediately on a deferred read-to-write upgrade.
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return "", err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	var cfg Config
	var raw string
	err = conn.QueryRowContext(ctx, "SELECT v FROM kv WHERE k='config'").Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return "", err
		}
	}
	var found bool
	for _, a := range cfg.Accounts {
		if id != "" && a.ID == id && (rotate || active(a)) {
			found = true
			break
		}
	}
	if !found {
		return "", errors.New("请先保存并启用该账号")
	}
	var key string
	err = conn.QueryRowContext(ctx, "SELECT token FROM subscriptions WHERE account_id=?", id).Scan(&key)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if key == "" || rotate {
		var secret [32]byte
		if _, err = rand.Read(secret[:]); err != nil {
			return "", err
		}
		key = hex.EncodeToString(secret[:])
		statement := "INSERT INTO subscriptions(account_id,token) VALUES(?,?) ON CONFLICT(account_id) DO NOTHING"
		if rotate {
			statement = "INSERT INTO subscriptions(account_id,token) VALUES(?,?) ON CONFLICT(account_id) DO UPDATE SET token=excluded.token"
		}
		_, err = conn.ExecContext(ctx, statement, id, key)
		if err == nil && !rotate {
			err = conn.QueryRowContext(ctx, "SELECT token FROM subscriptions WHERE account_id=?", id).Scan(&key)
		}
		if err != nil {
			return "", err
		}
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return "", err
	}
	committed = true
	return subscriptionPrefix + key, nil
}

func validateExternalOrigin(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("请输入完整外部 HTTPS 地址，例如 https://panel.example.org:8888")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "", errors.New("外部面板地址不能使用本机回环地址，请填写客户端可访问的 HTTPS 域名或地址")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return "", errors.New("外部面板地址不能使用本机回环地址，请填写客户端可访问的 HTTPS 域名或地址")
		}
	} else if !domain(host) {
		return "", errors.New("外部面板地址域名或 IP 无效")
	}
	if p := u.Port(); p != "" && !validPort(p, 1) {
		return "", errors.New("外部面板地址端口无效")
	}
	return "https://" + u.Host, nil
}

func singboxImportURI(remoteURL, label string) string {
	return "sing-box://import-remote-profile?url=" + url.QueryEscape(remoteURL) + "#" + url.PathEscape(label)
}

// buildSingboxConfig builds a sing-box 1.13+ client profile with zero deprecated fields.
func buildSingboxConfig(c Config, a Account, preferredHost, preferredProto string, includeTUN bool) singboxDocument {
	domains := configDomains(c)
	if len(domains) == 0 {
		domains = []string{strings.ToLower(strings.TrimSpace(c.Domain))}
	}
	label := a.Remark
	if label == "" {
		label = a.Name
	}
	protocols := []string{"https"}
	if c.QUIC {
		protocols = append(protocols, "quic")
	}
	wantProto := strings.ToLower(strings.TrimSpace(preferredProto))
	if wantProto != "quic" || !c.QUIC {
		wantProto = "https"
	}
	wantHost := strings.ToLower(strings.TrimSpace(preferredHost))
	hostMatched := false
	for _, d := range domains {
		if d == wantHost {
			hostMatched = true
			break
		}
	}
	if !hostMatched {
		wantHost = domains[0]
	}

	multi := len(domains) > 1
	var nodeTags []string
	var nodeOutbounds []any
	defaultTag := ""
	for _, host := range domains {
		for _, p := range protocols {
			tag := label + " · " + strings.ToUpper(p)
			if multi {
				tag = label + " · " + host + " · " + strings.ToUpper(p)
			}
			nodeTags = append(nodeTags, tag)
			if host == wantHost && p == wantProto {
				defaultTag = tag
			}
			node := singboxNaiveOutbound{
				Type:       "naive",
				Tag:        tag,
				Server:     host,
				ServerPort: c.Port,
				Username:   a.Name,
				Password:   a.Password,
				TLS: singboxTLS{
					Enabled:    true,
					ServerName: host,
				},
			}
			if p == "quic" {
				node.QUIC = true
				node.QUICCongestionControl = "bbr"
			}
			nodeOutbounds = append(nodeOutbounds, node)
		}
	}
	if defaultTag == "" && len(nodeTags) > 0 {
		defaultTag = nodeTags[0]
	}

	var inbounds []any
	if includeTUN {
		inbounds = append(inbounds, singboxTunInbound{
			Type:        "tun",
			Tag:         "tun-in",
			Address:     []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
			AutoRoute:   true,
			StrictRoute: true,
		})
	}
	inbounds = append(inbounds, singboxMixedInbound{
		Type:       "mixed",
		Tag:        "mixed-in",
		Listen:     "127.0.0.1",
		ListenPort: 7890,
	})

	outbounds := make([]any, 0, len(nodeOutbounds)+2)
	outbounds = append(outbounds, singboxSelectorOutbound{
		Type:      "selector",
		Tag:       "n-ui",
		Outbounds: nodeTags,
		Default:   defaultTag,
	})
	outbounds = append(outbounds, nodeOutbounds...)
	outbounds = append(outbounds, singboxDirectOutbound{
		Type: "direct",
		Tag:  "direct",
	})

	return singboxDocument{
		Log: singboxLog{Level: "info", Timestamp: true},
		DNS: singboxDNS{
			Servers: []singboxDNSServer{
				{Tag: "local", Type: "local"},
				{Tag: "remote", Type: "https", Server: "1.1.1.1", Detour: "n-ui"},
			},
			Final: "remote",
		},
		Inbounds:  inbounds,
		Outbounds: outbounds,
		Route: singboxRoute{
			Rules: []singboxRouteRule{
				{Action: "sniff"},
				{Protocol: "dns", Action: "hijack-dns"},
				{IPIsPrivate: true, Outbound: "direct"},
			},
			Final:                 "n-ui",
			AutoDetectInterface:   true,
			DefaultDomainResolver: singboxDomainResolver{Server: "local"},
		},
	}
}

func singboxProfileJSON(c Config, a Account, preferredProto string, includeTUN bool) ([]byte, error) {
	return singboxProfileJSONForHost(c, a, "", preferredProto, includeTUN)
}

func singboxProfileJSONForHost(c Config, a Account, preferredHost, preferredProto string, includeTUN bool) ([]byte, error) {
	doc := buildSingboxConfig(c, a, preferredHost, preferredProto, includeTUN)
	return json.MarshalIndent(doc, "", "  ")
}

func clashProfile(c Config, a Account) string {
	quote := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	domains := configDomains(c)
	if len(domains) == 0 {
		domains = []string{strings.ToLower(strings.TrimSpace(c.Domain))}
	}
	label := a.Remark
	if label == "" {
		label = a.Name
	}
	var out strings.Builder
	out.WriteString("mixed-port: 7890\nallow-lan: false\nmode: rule\nproxies:\n")
	protocols := []string{"https"}
	if c.QUIC {
		protocols = append(protocols, "quic")
	}
	multi := len(domains) > 1
	var names []string
	for _, host := range domains {
		for _, p := range protocols {
			rawName := label + " · " + strings.ToUpper(p)
			if multi {
				rawName = label + " · " + host + " · " + strings.ToUpper(p)
			}
			name := quote(rawName)
			names = append(names, name)
			fmt.Fprintf(&out, "  - name: %s\n    type: naive\n    server: %s\n    port: %d\n    username: %s\n    password: %s\n    protocol: %s\n", name, quote(host), c.Port, quote(a.Name), quote(a.Password), p)
		}
	}
	fmt.Fprintf(&out, "proxy-groups:\n  - name: n-ui\n    type: select\n    proxies: [%s]\nrules:\n  - MATCH,n-ui\n", strings.Join(names, ", "))
	return out.String()
}

func requestExplicitlyPlainHTTP(r *http.Request) bool {
	if r.TLS != nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "http") {
		return true
	}
	cfv := strings.ToLower(r.Header.Get("CF-Visitor"))
	if strings.Contains(cfv, `"scheme":"http"`) && !strings.Contains(cfv, `"scheme":"https"`) {
		return true
	}
	return false
}

func serveSubscription(w http.ResponseWriter, r *http.Request) {
	if (r.TLS == nil && !local) || requestExplicitlyPlainHTTP(r) {
		http.Error(w, "请通过 HTTPS 或同机 HTTPS 反代访问订阅", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	rawKey := strings.TrimPrefix(r.URL.Path, subscriptionPrefix)
	asSingbox := false
	key := rawKey
	if strings.HasSuffix(rawKey, ".json") {
		asSingbox = true
		key = strings.TrimSuffix(rawKey, ".json")
	} else {
		f := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
		if f == "singbox" || f == "sing-box" {
			asSingbox = true
		}
	}
	if !match("[a-f0-9]{64}", key) {
		http.NotFound(w, r)
		return
	}
	// Read credentials and live configuration in one SQLite snapshot.
	var id, raw string
	err := db.QueryRow("SELECT s.account_id,k.v FROM subscriptions s JOIN kv k ON k.k='config' WHERE s.token=?", key).Scan(&id, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	var cfg Config
	if err != nil || json.Unmarshal([]byte(raw), &cfg) != nil {
		http.Error(w, "订阅暂不可用", 503)
		return
	}
	for _, a := range cfg.Accounts {
		if a.ID == id && active(a) {
			w.Header().Set("Referrer-Policy", "no-referrer")
			if asSingbox {
				host := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("host")))
				proto := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("proto")))
				includeTUN := strings.TrimSpace(r.URL.Query().Get("tun")) != "0"
				payload, mErr := singboxProfileJSONForHost(cfg, a, host, proto, includeTUN)
				if mErr != nil {
					http.Error(w, "生成 sing-box 配置失败", 500)
					return
				}
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				_, _ = w.Write(payload)
				return
			}
			w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
			fmt.Fprint(w, clashProfile(cfg, a))
			return
		}
	}
	http.NotFound(w, r)
}
