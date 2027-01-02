package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/crypto/bcrypt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type totpState struct {
	Secret   string `json:"secret"`
	Enabled  bool   `json:"enabled"`
	LastStep int64  `json:"lastStep,omitempty"`
}

type AuditEntry struct {
	Time   string `json:"time"`
	IP     string `json:"ip"`
	Action string `json:"action"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type DraftState struct {
	PanelPath *string  `json:"panelPath,omitempty"`
	Config    Config   `json:"config"`
	Notes     []string `json:"notes,omitempty"`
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
	pathMu       sync.RWMutex
	cachedPath   string
	pendingMu    sync.Mutex
	pendingTOTPs = map[string]pendingTOTPEntry{}
	auditMu      sync.Mutex
)

type pendingTOTPEntry struct {
	secret  string
	expires time.Time
}

var errTOTPAlreadyEnabled = errors.New("两步验证已开启，如需更换验证器请先关闭两步验证后再重新绑定")
var beforeTOTPCommit func()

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
	if db != nil {
		if raw, err := get("panel_path"); err == nil {
			norm, nErr := normalizePanelPath(raw)
			if nErr != nil {
				norm = ""
			}
			pathMu.Lock()
			cachedPath = norm
			pathMu.Unlock()
			return norm
		}
	}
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

func loadDraft() (*DraftState, error) {
	raw, err := get("draft")
	if err != nil || raw == "" {
		return nil, err
	}
	var d DraftState
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		return nil, err
	}
	if d.Config.Accounts == nil {
		d.Config.Accounts = []Account{}
	}
	return &d, nil
}

func saveDraft(d *DraftState) error {
	if d == nil {
		return clearDraft()
	}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return set("draft", string(b))
}

func clearDraft() error {
	if db == nil {
		return nil
	}
	_, err := db.Exec("DELETE FROM kv WHERE k='draft'")
	return err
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

func matchTOTPStep(secret, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if !match("[0-9]{6}", code) {
		return 0, false
	}
	step := now.Unix() / 30
	for delta := int64(-1); delta <= 1; delta++ {
		cand := step + delta
		want, err := totpCodeAt(secret, cand)
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return cand, true
		}
	}
	return 0, false
}

func verifyTOTP(secret, code string, now time.Time) bool {
	_, ok := matchTOTPStep(secret, code, now)
	return ok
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

func clearPendingTOTPs(sid string) {
	pendingMu.Lock()
	if sid == "" {
		clear(pendingTOTPs)
	} else {
		delete(pendingTOTPs, sid)
	}
	pendingMu.Unlock()
}

func setupTOTP(sid, adminUser, host string) (map[string]any, error) {
	if sid == "" {
		return nil, errors.New("会话无效，请重新登录")
	}
	st, err := loadTOTP()
	if err != nil {
		return nil, err
	}
	if st.Enabled {
		return nil, errTOTPAlreadyEnabled
	}
	account := strings.TrimSpace(adminUser)
	if account == "" {
		account = defaultAdminUser
	}
	if h := strings.TrimSpace(host); h != "" {
		account += "@" + h
	}
	secret := generateTOTPSecret()
	uri := totpURI(account, secret)
	qr, err := encodeQR(uri)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	pendingMu.Lock()
	for k, v := range pendingTOTPs {
		if now.After(v.expires) {
			delete(pendingTOTPs, k)
		}
	}
	pendingTOTPs[sid] = pendingTOTPEntry{
		secret:  secret,
		expires: now.Add(10 * time.Minute),
	}
	pendingMu.Unlock()
	return map[string]any{"secret": secret, "uri": uri, "qr": qr}, nil
}

func enableTOTP(w http.ResponseWriter, r *http.Request, sid, code string) error {
	if sid == "" {
		return errors.New("会话无效，请重新登录")
	}
	rlKey := "totp-en:" + sid
	if err := checkSecAttempt(rlKey); err != nil {
		return err
	}
	now := time.Now()
	pendingMu.Lock()
	entry, ok := pendingTOTPs[sid]
	if ok && now.After(entry.expires) {
		delete(pendingTOTPs, sid)
		ok = false
	}
	pendingMu.Unlock()
	if !ok || entry.secret == "" {
		return errors.New("两步验证绑定已过期，请重新生成二维码")
	}
	if !verifyTOTP(entry.secret, code, now) {
		recordSecFailure(rlKey)
		return errors.New("6 位动态验证码不正确")
	}
	if hook := beforeTOTPCommit; hook != nil {
		hook()
	}

	credMu.Lock()
	defer credMu.Unlock()

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var rawTOTP string
	if err := tx.QueryRow("SELECT v FROM kv WHERE k='totp'").Scan(&rawTOTP); err != nil && err != sql.ErrNoRows {
		return err
	}
	var live totpState
	if rawTOTP != "" && json.Unmarshal([]byte(rawTOTP), &live) == nil && live.Enabled {
		clearPendingTOTPs(sid)
		return errTOTPAlreadyEnabled
	}

	var liveVer string
	if err := tx.QueryRow("SELECT v FROM kv WHERE k='admin_ver'").Scan(&liveVer); err != nil && err != sql.ErrNoRows {
		return err
	}
	auth.Lock()
	rec, sessionAlive := sessions[sid]
	sessionValid := sessionAlive && time.Now().Before(rec.expires) && rec.ver == liveVer
	auth.Unlock()
	if !sessionValid {
		clearPendingTOTPs(sid)
		return errCredentialConflict
	}

	// Re-check pending entry under credMu so a single session cannot double-consume it concurrently.
	pendingMu.Lock()
	curEntry, stillPending := pendingTOTPs[sid]
	if !stillPending || curEntry.secret != entry.secret || time.Now().After(curEntry.expires) {
		pendingMu.Unlock()
		return errors.New("两步验证绑定已过期，请重新生成二维码")
	}
	pendingMu.Unlock()

	encoded, err := json.Marshal(totpState{Secret: entry.secret, Enabled: true})
	if err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT OR REPLACE INTO kv VALUES('totp',?)", string(encoded)); err != nil {
		return err
	}
	nextVer := token()[:16]
	if _, err := tx.Exec("INSERT OR REPLACE INTO kv VALUES('admin_ver',?)", nextVer); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	cachedCredVer = nextVer

	// Rotate the activating browser's session and immediately revoke all other pre-2FA sessions.
	auth.Lock()
	clear(sessions)
	delete(secAttempts, rlKey)
	issueSession(w, r, nextVer)
	auth.Unlock()

	// Consume all pending setup states once first-time binding succeeds.
	clearPendingTOTPs("")
	return nil
}

func disableTOTP(r *http.Request, password, code string) error {
	rlKey := "totp-dis:" + rateLimitKey(clientKey(r))
	if err := checkSecAttempt(rlKey); err != nil {
		return err
	}
	snap, err := readAdminSnapshot()
	if err != nil {
		return errors.New("读取管理员凭据失败")
	}
	releaseBcrypt, slotErr := acquireBcryptSlot(r)
	if slotErr != nil {
		return slotErr
	}
	pwErr := bcrypt.CompareHashAndPassword([]byte(snap.hash), []byte(password))
	releaseBcrypt()
	if snap.hash == "" || pwErr != nil {
		recordSecFailure(rlKey)
		return errors.New("当前口令错误")
	}
	if !snap.totpEnabled {
		return errors.New("尚未启用两步验证")
	}
	if !verifyTOTP(snap.totpSecret, code, time.Now()) {
		recordSecFailure(rlKey)
		return errors.New("6 位动态验证码不正确")
	}

	credMu.Lock()
	defer credMu.Unlock()

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	readKV := func(k string) (string, error) {
		var v string
		e := tx.QueryRow("SELECT v FROM kv WHERE k=?", k).Scan(&v)
		if e == sql.ErrNoRows {
			return "", nil
		}
		return v, e
	}
	liveVer, err := readKV("admin_ver")
	if err != nil {
		return err
	}
	liveHash, err := readKV("admin")
	if err != nil {
		return err
	}
	rawTOTP, err := readKV("totp")
	if err != nil {
		return err
	}
	var liveTOTP totpState
	if rawTOTP != "" {
		_ = json.Unmarshal([]byte(rawTOTP), &liveTOTP)
	}
	if liveVer != snap.ver || liveHash != snap.hash || !liveTOTP.Enabled || liveTOTP.Secret != snap.totpSecret {
		return errCredentialConflict
	}

	encoded, _ := json.Marshal(totpState{Enabled: false})
	if _, err := tx.Exec("INSERT OR REPLACE INTO kv VALUES('totp',?)", string(encoded)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	clearSecAttempts(rlKey)
	clearPendingTOTPs("")
	return nil
}

func recordAudit(ip, action string, ok bool, detail string) {
	if db == nil {
		return
	}
	now := time.Now()
	auditMu.Lock()
	defer auditMu.Unlock()
	entries := filterAuditByRetention(readAuditLocked(), getLogRetentionDays(), now)
	entries = append([]AuditEntry{{
		Time:   now.Format("2006-01-02 15:04:05"),
		IP:     ip,
		Action: action,
		OK:     ok,
		Detail: detail,
	}}, entries...)
	if len(entries) > 200 {
		entries = entries[:200]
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
	now := time.Now()
	days := getLogRetentionDays()
	auditMu.Lock()
	defer auditMu.Unlock()
	raw := readAuditLocked()
	filtered := filterAuditByRetention(raw, days, now)
	if len(filtered) != len(raw) {
		if b, err := json.Marshal(filtered); err == nil {
			_ = set("audit", string(b))
		}
	}
	return filtered
}

func backupDigest(cfg Config, panelPath string) string {
	b, _ := json.Marshal(struct {
		Config    Config `json:"config"`
		PanelPath string `json:"panelPath"`
	}{Config: cfg, PanelPath: panelPath})
	return digest(b)
}

func exportBackup() (BackupPayload, error) {
	lock.Lock()
	c, err := current()
	pp := getPanelPath()
	lock.Unlock()
	if err != nil {
		return BackupPayload{}, err
	}
	return BackupPayload{
		Format:     "navie-backup",
		Version:    strings.TrimSpace(panelVersion),
		ExportedAt: time.Now().UTC().Format(time.RFC3339),
		Config:     c,
		PanelPath:  pp,
		SHA256:     backupDigest(c, pp),
	}, nil
}

func validateDraftFields(c Config) error {
	normalizeConfigDomains(&c)
	if c.Port < 1 || c.Port > 65535 || c.Port == 80 {
		return errors.New("备份中的 HTTPS 端口无效")
	}
	if c.Domain != "" && !domain(c.Domain) {
		return errors.New("备份中的域名无效")
	}
	if 1+len(c.ExtraDomains) > maxConfigDomains {
		return fmt.Errorf("备份中域名数量超过上限（最多 %d 个）", maxConfigDomains)
	}
	seenDomains := map[string]bool{}
	if c.Domain != "" {
		seenDomains[c.Domain] = true
	}
	for _, ed := range c.ExtraDomains {
		if !domain(ed.Domain) || seenDomains[ed.Domain] {
			return errors.New("备份中的附加域名无效或重复")
		}
		seenDomains[ed.Domain] = true
	}
	allDomains := configDomains(c)
	if c.Cert != "auto" && c.Cert != "file" {
		return errors.New("备份中的证书类型无效")
	}
	if c.Cert == "auto" && c.Port != 443 {
		return errors.New("独立端口请选择 DNS 或已有证书")
	}
	if !validTLSMin(c.TLSMin) {
		return errors.New("备份中的 TLS 协议版本无效")
	}
	switch c.Mode {
	case "template":
		if !match("studio|journal", c.Site) || len(c.Title) > 200 || len(c.Description) > 5000 {
			return errors.New("备份中的模板内容无效")
		}
	case "zip":
		if c.Bundle != "" && !match("[a-f0-9]{48}", c.Bundle) {
			return errors.New("备份中的静态站点标识无效")
		}
	case "reverse":
		if c.Upstream != "" {
			if e := validateUpstreamForDomains(c.Upstream, allDomains, c.Port); e != nil {
				return e
			}
		}
	default:
		return errors.New("备份中的网站模式无效")
	}
	for _, ed := range c.ExtraDomains {
		switch ed.Mode {
		case "", "inherit":
		case "template":
			if !match("studio|journal", ed.Site) || len(ed.Title) > 200 || len(ed.Description) > 5000 {
				return errors.New("备份中的附加域名模板内容无效")
			}
		case "zip":
			if ed.Bundle != "" && !match("[a-f0-9]{48}", ed.Bundle) {
				return errors.New("备份中的附加域名静态站点标识无效")
			}
		case "reverse":
			if ed.Upstream != "" {
				if e := validateUpstreamForDomains(ed.Upstream, allDomains, c.Port); e != nil {
					return e
				}
			}
		default:
			return errors.New("备份中的附加域名网站模式无效")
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
			return errors.New("备份中的代理账号格式无效")
		}
		if len(a.Remark) > 64 || strings.ContainsAny(a.Remark, "\r\n\x00") {
			return errors.New("备份中的账号备注无效")
		}
		seen[a.Name] = true
		if a.Expires != "" {
			if _, e := time.Parse(time.RFC3339, a.Expires); e != nil {
				return errors.New("备份中的到期时间无效")
			}
		}
	}
	return nil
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
	normalizeConfigDomains(&in.Config)
	for i := range in.Config.Accounts {
		if in.Config.Accounts[i].ID == "" {
			in.Config.Accounts[i].ID = token()[:16]
		}
	}

	var notes []string
	canApply := true
	if in.Config.Domain == "" {
		notes = append(notes, "备份中尚未填写服务域名，已保存为草稿；请补填域名后再点「保存并应用」")
		canApply = false
	}
	if !exists("core/caddy") {
		notes = append(notes, "本机尚未安装代理核心，已保存为草稿；安装核心后再点「保存并应用」")
		canApply = false
	}
	if in.Config.Cert == "file" && (!exists(in.Config.Chain) || !exists(in.Config.Key)) {
		notes = append(notes, "备份中的本地证书文件在本机不存在，请补传或重新签发证书后再点「保存并应用」")
		canApply = false
	}
	if in.Config.Mode == "zip" && !exists("public/"+in.Config.Bundle+"/index.html") {
		notes = append(notes, "备份中的静态站点压缩包目录在本机不存在，请重新上传 ZIP 后再点「保存并应用」")
		canApply = false
	}
	for _, ed := range in.Config.ExtraDomains {
		if ed.Mode == "zip" && !exists("public/"+ed.Bundle+"/index.html") {
			notes = append(notes, fmt.Sprintf("备份中域名 %s 的静态站点目录在本机不存在，请重新上传后再点「保存并应用」", ed.Domain))
			canApply = false
		}
	}

	if canApply {
		if err := validate(in.Config); err != nil {
			return nil, fmt.Errorf("备份配置校验失败：%w", err)
		}
		// Apply live config FIRST. Only switch panel path after apply succeeds so
		// failures never orphan the browser on an unreachable path.
		warn, err := applyWithPath(in.Config, &normPath)
		if err != nil {
			return nil, err
		}
		if warn != "" {
			notes = append(notes, warn)
		}
		return map[string]any{"applied": true, "draft": false, "panelPath": normPath, "notes": notes}, nil
	}

	if err := validateDraftFields(in.Config); err != nil {
		return nil, err
	}
	// Never overwrite live kv["config"] with an incomplete backup; save to kv["draft"]
	// so scheduler/expire() keeps the live Caddyfile and service completely untouched.
	if normPath != getPanelPath() {
		display := normPath
		if display == "" {
			display = "/"
		}
		notes = append(notes, "应用草稿后，管理入口将切换至 "+display)
	}
	if err := saveDraft(&DraftState{Config: in.Config, Notes: notes, PanelPath: &normPath}); err != nil {
		return nil, err
	}
	return map[string]any{"applied": false, "draft": true, "panelPath": getPanelPath(), "notes": notes}, nil
}
