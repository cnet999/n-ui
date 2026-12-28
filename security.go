package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
	"time"
)

type totpState struct {
	Secret  string `json:"secret"`
	Enabled bool   `json:"enabled"`
}

type AuditEntry struct {
	Time   string `json:"time"`
	IP     string `json:"ip"`
	Action string `json:"action"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type BackupPayload struct {
	Format     string `json:"format"`
	Version    string `json:"version"`
	ExportedAt string `json:"exportedAt"`
	Config     Config `json:"config"`
	PanelPath  string `json:"panelPath"`
	SHA256     string `json:"sha256"`
}

var (
	pathMu      sync.RWMutex
	cachedPath  string
	pendingMu   sync.Mutex
	pendingTOTP struct {
		secret  string
		expires time.Time
	}
	auditMu sync.Mutex
)

func normalizePanelPath(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "/" {
		return "", nil
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	if !strings.HasSuffix(s, "/") {
		s += "/"
	}
	if !match("/[a-zA-Z0-9_-]{3,48}/", s) {
		return "", errors.New("面板路径须为 3–48 位字母、数字、- 或 _（如 /panel-abc/），留空则恢复为 /")
	}
	lower := strings.ToLower(s)
	if lower == "/api/" || lower == "/assets/" || lower == "/static/" {
		return "", errors.New("不能使用保留路径 /api/ 或 /assets/")
	}
	return s, nil
}

func loadPanelPath() error {
	raw, err := get("panel_path")
	if err != nil {
		return err
	}
	norm, err := normalizePanelPath(raw)
	if err != nil {
		norm = ""
	}
	pathMu.Lock()
	cachedPath = norm
	pathMu.Unlock()
	return nil
}

func getPanelPath() string {
	pathMu.RLock()
	p := cachedPath
	pathMu.RUnlock()
	return p
}

func setPanelPath(raw string) (string, error) {
	norm, err := normalizePanelPath(raw)
	if err != nil {
		return "", err
	}
	if err := set("panel_path", norm); err != nil {
		return "", err
	}
	pathMu.Lock()
	cachedPath = norm
	pathMu.Unlock()
	return norm, nil
}

func generateTOTPSecret() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
}

func totpCodeAt(secret string, step int64) (string, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(key) < 10 {
		return "", errors.New("TOTP 密钥无效")
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", bin%1000000), nil
}

func verifyTOTP(secret, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if !match("[0-9]{6}", code) {
		return false
	}
	step := now.Unix() / 30
	for delta := int64(-1); delta <= 1; delta++ {
		want, err := totpCodeAt(secret, step+delta)
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

func totpURI(account, secret string) string {
	label := "navie:" + account
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", "navie")
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + url.PathEscape(label) + "?" + q.Encode()
}

func loadTOTP() (totpState, error) {
	var st totpState
	raw, err := get("totp")
	if err != nil || raw == "" {
		return st, err
	}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return totpState{}, err
	}
	return st, nil
}

func saveTOTP(st totpState) error {
	b, _ := json.Marshal(st)
	return set("totp", string(b))
}

func setupTOTP(host string) (map[string]any, error) {
	account := host
	if account == "" {
		account = "admin"
	}
	secret := generateTOTPSecret()
	uri := totpURI(account, secret)
	qr, err := encodeQR(uri)
	if err != nil {
		return nil, err
	}
	pendingMu.Lock()
	pendingTOTP.secret = secret
	pendingTOTP.expires = time.Now().Add(10 * time.Minute)
	pendingMu.Unlock()
	return map[string]any{"secret": secret, "uri": uri, "qr": qr}, nil
}

func enableTOTP(code string) error {
	pendingMu.Lock()
	secret := pendingTOTP.secret
	exp := pendingTOTP.expires
	pendingMu.Unlock()
	if secret == "" || time.Now().After(exp) {
		return errors.New("两步验证绑定已过期，请重新生成二维码")
	}
	if !verifyTOTP(secret, code, time.Now()) {
		return errors.New("6 位动态验证码不正确")
	}
	if err := saveTOTP(totpState{Secret: secret, Enabled: true}); err != nil {
		return err
	}
	pendingMu.Lock()
	pendingTOTP.secret = ""
	pendingMu.Unlock()
	return nil
}

func recordAudit(ip, action string, ok bool, detail string) {
	if db == nil {
		return
	}
	auditMu.Lock()
	defer auditMu.Unlock()
	entries := readAuditLocked()
	entries = append([]AuditEntry{{
		Time:   time.Now().Format("2006-01-02 15:04:05"),
		IP:     ip,
		Action: action,
		OK:     ok,
		Detail: detail,
	}}, entries...)
	if len(entries) > 100 {
		entries = entries[:100]
	}
	b, _ := json.Marshal(entries)
	_ = set("audit", string(b))
}

func readAuditLocked() []AuditEntry {
	raw, err := get("audit")
	if err != nil || raw == "" {
		return []AuditEntry{}
	}
	var entries []AuditEntry
	if json.Unmarshal([]byte(raw), &entries) != nil || entries == nil {
		return []AuditEntry{}
	}
	return entries
}

func getAuditLogs() []AuditEntry {
	auditMu.Lock()
	defer auditMu.Unlock()
	return readAuditLocked()
}

func backupDigest(cfg Config, panelPath string) string {
	b, _ := json.Marshal(struct {
		Config    Config `json:"config"`
		PanelPath string `json:"panelPath"`
	}{Config: cfg, PanelPath: panelPath})
	return digest(b)
}

func exportBackup() (BackupPayload, error) {
	c, err := current()
	if err != nil {
		return BackupPayload{}, err
	}
	pp := getPanelPath()
	return BackupPayload{
		Format:     "navie-backup",
		Version:    strings.TrimSpace(panelVersion),
		ExportedAt: time.Now().UTC().Format(time.RFC3339),
		Config:     c,
		PanelPath:  pp,
		SHA256:     backupDigest(c, pp),
	}, nil
}

func restoreBackup(r io.Reader) (map[string]any, error) {
	var in BackupPayload
	if err := json.NewDecoder(io.LimitReader(r, 2<<20)).Decode(&in); err != nil {
		return nil, errors.New("备份文件 JSON 格式无效")
	}
	if in.Format != "navie-backup" {
		return nil, errors.New("不是有效的 navie 配置备份文件")
	}
	if in.Config.Accounts == nil {
		in.Config.Accounts = []Account{}
	}
	if in.SHA256 != backupDigest(in.Config, in.PanelPath) {
		return nil, errors.New("备份文件 SHA-256 校验失败，文件可能已损坏或被修改")
	}
	normPath, err := normalizePanelPath(in.PanelPath)
	if err != nil {
		return nil, err
	}
	in.Config.Domain = strings.ToLower(strings.TrimSpace(in.Config.Domain))
	for i := range in.Config.Accounts {
		if in.Config.Accounts[i].ID == "" {
			in.Config.Accounts[i].ID = token()[:16]
		}
	}

	var notes []string
	canApply := exists("core/caddy")
	if in.Config.Cert == "file" && (!exists(in.Config.Chain) || !exists(in.Config.Key)) {
		notes = append(notes, "备份中的本地证书文件在本机不存在，请补传或重新签发证书后再点「保存并应用」")
		canApply = false
	}
	if in.Config.Mode == "zip" && !exists("public/"+in.Config.Bundle+"/index.html") {
		notes = append(notes, "备份中的静态站点压缩包目录在本机不存在，请重新上传 ZIP 后再点「保存并应用」")
		canApply = false
	}

	// Validate everything except missing local cert/zip files when migrating hosts.
	if canApply {
		if err := validate(in.Config); err != nil {
			return nil, fmt.Errorf("备份配置校验失败：%w", err)
		}
	} else {
		if !domain(in.Config.Domain) || in.Config.Port < 1 || in.Config.Port > 65535 || in.Config.Port == 80 {
			return nil, errors.New("备份中的域名或端口无效")
		}
		seen := map[string]bool{}
		for _, a := range in.Config.Accounts {
			if seen[a.Name] || !match("[a-zA-Z0-9_.-]{1,64}", a.Name) || !match("[a-zA-Z0-9_.~-]{12,128}", a.Password) {
				return nil, errors.New("备份中的代理账号格式无效")
			}
			seen[a.Name] = true
		}
	}

	if _, err := setPanelPath(normPath); err != nil {
		return nil, err
	}
	if canApply {
		warn, err := apply(in.Config)
		if err != nil {
			return nil, err
		}
		if warn != "" {
			notes = append(notes, warn)
		}
		return map[string]any{"applied": true, "panelPath": normPath, "notes": notes}, nil
	}
	b, _ := json.Marshal(in.Config)
	if err := set("config", string(b)); err != nil {
		return nil, err
	}
	if !exists("core/caddy") {
		notes = append(notes, "尚未安装代理核心，已仅恢复配置到面板数据库")
	}
	return map[string]any{"applied": false, "panelPath": normPath, "notes": notes}, nil
}
