package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

const defaultLogRetentionDays = 30

var allowedRetentionDays = []int{0, 1, 7, 14, 30, 90, 180, 365}

func getLogRetentionDays() int {
	if db == nil {
		return defaultLogRetentionDays
	}
	raw, err := get("log_retention_days")
	if err != nil || strings.TrimSpace(raw) == "" {
		return defaultLogRetentionDays
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || !slices.Contains(allowedRetentionDays, n) {
		return defaultLogRetentionDays
	}
	return n
}

func setLogRetentionDays(days int) error {
	if !slices.Contains(allowedRetentionDays, days) {
		return errors.New("不支持的日志保留时长选项")
	}
	if err := set("log_retention_days", strconv.Itoa(days)); err != nil {
		return err
	}
	pruneAllLogs(days, time.Now())
	return nil
}

func filterAuditByRetention(entries []AuditEntry, days int, now time.Time) []AuditEntry {
	if len(entries) == 0 {
		return []AuditEntry{}
	}
	out := make([]AuditEntry, 0, len(entries))
	var cutoff time.Time
	if days > 0 {
		cutoff = now.AddDate(0, 0, -days)
	}
	for _, e := range entries {
		if days > 0 && e.Time != "" {
			if ts, err := time.ParseInLocation("2006-01-02 15:04:05", e.Time, time.Local); err == nil && ts.Before(cutoff) {
				continue
			}
		}
		out = append(out, e)
		if len(out) >= 200 {
			break
		}
	}
	return out
}

func parseLogLineTimestamp(line string) (time.Time, bool) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) == 0 {
		return time.Time{}, false
	}
	tok := fields[0]
	for _, layout := range []string{
		time.RFC3339,
		"2006-01-02T15:04:05-0700",
		"2006-01-02T15:04:05Z07:00",
	} {
		if ts, err := time.Parse(layout, tok); err == nil {
			return ts, true
		}
	}
	return time.Time{}, false
}

func pruneRenewalLog(days int, now time.Time) error {
	if days <= 0 || !exists("renewal.log") {
		return nil
	}
	raw, err := os.ReadFile("renewal.log")
	if err != nil || len(raw) == 0 {
		return nil
	}
	cutoff := now.AddDate(0, 0, -days)
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var kept []string
	keepBlock := true
	changed := false
	for i, line := range lines {
		if i == len(lines)-1 && line == "" {
			continue
		}
		if ts, ok := parseLogLineTimestamp(line); ok {
			if ts.Before(cutoff) {
				keepBlock = false
				changed = true
				continue
			}
			keepBlock = true
		}
		if keepBlock {
			kept = append(kept, line)
		} else {
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if len(kept) == 0 {
		return os.Remove("renewal.log")
	}
	return atomic("renewal.log", []byte(strings.Join(kept, "\n")+"\n"), 0640)
}

func pruneAllLogs(days int, now time.Time) {
	_ = getAuditLogs()
	_ = pruneRenewalLog(days, now)
	if days > 0 && runtime.GOOS == "linux" {
		_, _ = maintExec(15*time.Second, "journal-clean", strconv.Itoa(days))
	}
}

func readServiceLogs() string {
	if runtime.GOOS == "linux" {
		if out, err := maintExec(10*time.Second, "journal-tail"); err == nil {
			if strings.TrimSpace(out) != "" {
				return out
			}
			return "暂无服务运行日志"
		}
	}
	l := getLast()
	if l == "" {
		return "暂无最近操作与服务运行日志"
	}
	return l
}

func clearPanelLogs(target string) error {
	switch target {
	case "audit", "renewal", "service", "all":
	default:
		return errors.New("未知的日志清理目标")
	}
	if target == "audit" || target == "all" {
		auditMu.Lock()
		_ = set("audit", "[]")
		auditMu.Unlock()
	}
	if target == "renewal" || target == "all" {
		if err := os.Remove("renewal.log"); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if target == "service" || target == "all" {
		lastMu.Lock()
		last = ""
		lastMu.Unlock()
		if runtime.GOOS == "linux" {
			_, _ = maintExec(15*time.Second, "journal-clean", "clear")
		}
	}
	return nil
}

type CleanupScanResult struct {
	PanelCacheBytes     int64 `json:"panelCacheBytes"`
	PublicOrphanBytes   int64 `json:"publicOrphanBytes"`
	CertOrphanBytes     int64 `json:"certOrphanBytes"`
	BuildCacheBytes     int64 `json:"buildCacheBytes"`
	DBReclaimableBytes  int64 `json:"dbReclaimableBytes"`
	SystemTrashBytes    int64 `json:"systemTrashBytes"`
	AptCacheBytes       int64 `json:"aptCacheBytes"`
	TmpTrashBytes       int64 `json:"tmpTrashBytes"`
	RotatedLogBytes     int64 `json:"rotatedLogBytes"`
	JournalArchiveBytes int64 `json:"journalArchiveBytes"`
	SystemSupported     bool  `json:"systemSupported"`
}

func dirSizeBytes(p string) int64 {
	var total int64
	_ = filepath.WalkDir(p, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, iErr := d.Info(); iErr == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

func protectedPublicIDs() map[string]bool {
	keep := map[string]bool{}
	addCfg := func(c Config) {
		if c.Bundle != "" {
			keep[c.Bundle] = true
		}
		for _, ed := range c.ExtraDomains {
			if ed.Bundle != "" {
				keep[ed.Bundle] = true
			}
		}
	}
	if c, err := current(); err == nil {
		addCfg(c)
	}
	if d, err := loadDraft(); err == nil && d != nil {
		addCfg(d.Config)
	}
	for _, cf := range []string{conf, "core/candidate"} {
		if b, err := os.ReadFile(cf); err == nil {
			p, extras := extractSiteIDs(b)
			if p != "" {
				keep[p] = true
			}
			for _, id := range extras {
				if id != "" {
					keep[id] = true
				}
			}
		}
	}
	return keep
}

func protectedCertDirs() map[string]bool {
	keep := map[string]bool{"panel": true}
	addCfg := func(c Config) {
		if c.Cert != "file" {
			return
		}
		for _, p := range []string{c.Chain, c.Key} {
			if p != "" {
				keep[filepath.Base(filepath.Dir(p))] = true
			}
		}
	}
	if c, err := current(); err == nil {
		addCfg(c)
	}
	if d, err := loadDraft(); err == nil && d != nil {
		addCfg(d.Config)
	}
	acc := accessFromEnv()
	for _, p := range []string{acc.cert, acc.key} {
		if p != "" {
			keep[filepath.Base(filepath.Dir(p))] = true
		}
	}
	if t := getTask(); t != nil && t.Op == "dns" {
		if t.Done && t.Error == "" {
			if res, ok := t.Result.(dnsCertResult); ok && res.Chain != "" {
				keep[filepath.Base(filepath.Dir(res.Chain))] = true
			}
		}
	}
	return keep
}

func scanOrCleanPanelCache(deleteNow bool) (pubBytes, certBytes, buildBytes, dbBytes int64) {
	t := getTask()
	installBusy := t != nil && t.Running && t.Op == "install"
	dnsBusy := t != nil && t.Running && t.Op == "dns"

	pubKeep := protectedPublicIDs()
	if entries, err := os.ReadDir("public"); err == nil {
		for _, ent := range entries {
			name := ent.Name()
			if !ent.IsDir() || pubKeep[name] || !match("[a-f0-9]{48}", name) {
				continue
			}
			full := filepath.Join("public", name)
			sz := dirSizeBytes(full)
			pubBytes += sz
			if deleteNow {
				_ = os.RemoveAll(full)
			}
		}
	}

	if !dnsBusy {
		certKeep := protectedCertDirs()
		acmeBin := filepath.Join(acmeHome, "acme.sh")
		if entries, err := os.ReadDir("certs"); err == nil {
			for _, ent := range entries {
				name := ent.Name()
				if !ent.IsDir() || certKeep[name] {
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
				full := filepath.Join("certs", name)
				certBytes += dirSizeBytes(full)
				if deleteNow {
					_ = os.RemoveAll(full)
					if retiredDomain != "" && exists(acmeBin) {
						_, _ = command(15*time.Second, acmeBin, "--home", acmeHome, "--remove", "-d", retiredDomain, "--ecc")
					}
				}
			}
		}
	}

	if !installBusy {
		if matches, err := filepath.Glob("build-*"); err == nil {
			for _, m := range matches {
				if info, err := os.Stat(m); err == nil && info.IsDir() {
					buildBytes += dirSizeBytes(m)
					if deleteNow {
						_ = os.RemoveAll(m)
					}
				}
			}
		}
		for _, cacheDir := range []string{".cache", "go/pkg/mod/cache"} {
			if info, err := os.Stat(cacheDir); err == nil && info.IsDir() {
				buildBytes += dirSizeBytes(cacheDir)
				if deleteNow {
					_ = os.RemoveAll(cacheDir)
				}
			}
		}
	}

	if db != nil {
		var walSize int64
		if info, err := os.Stat("panel.db-wal"); err == nil {
			walSize = info.Size()
		}
		var freePages, pageSize int64
		_ = db.QueryRow("PRAGMA freelist_count").Scan(&freePages)
		_ = db.QueryRow("PRAGMA page_size").Scan(&pageSize)
		estDB := walSize + freePages*pageSize
		var beforeTotal int64
		for _, f := range []string{"panel.db", "panel.db-wal"} {
			if info, err := os.Stat(f); err == nil {
				beforeTotal += info.Size()
			}
		}
		if deleteNow {
			_, _ = db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
			_, _ = db.Exec("VACUUM")
			_, _ = db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
			var afterTotal int64
			for _, f := range []string{"panel.db", "panel.db-wal"} {
				if info, err := os.Stat(f); err == nil {
					afterTotal += info.Size()
				}
			}
			if beforeTotal > afterTotal {
				dbBytes = beforeTotal - afterTotal
			}
		} else {
			dbBytes = estDB
		}
	}
	if deleteNow {
		syncRenewTimer()
	}
	return
}

func scanCleanup() CleanupScanResult {
	pubB, certB, buildB, dbB := scanOrCleanPanelCache(false)
	res := CleanupScanResult{
		PanelCacheBytes:    pubB + certB + buildB + dbB,
		PublicOrphanBytes:  pubB,
		CertOrphanBytes:    certB,
		BuildCacheBytes:    buildB,
		DBReclaimableBytes: dbB,
		SystemSupported:    runtime.GOOS == "linux",
	}
	if out, err := maintExec(20*time.Second, "sys-scan"); err == nil && strings.TrimSpace(out) != "" {
		var sys struct {
			AptBytes            int64 `json:"aptBytes"`
			TmpBytes            int64 `json:"tmpBytes"`
			RotatedLogBytes     int64 `json:"rotatedLogBytes"`
			JournalArchiveBytes int64 `json:"journalArchiveBytes"`
		}
		if json.Unmarshal([]byte(out), &sys) == nil {
			res.SystemSupported = true
			res.AptCacheBytes = sys.AptBytes
			res.TmpTrashBytes = sys.TmpBytes
			res.RotatedLogBytes = sys.RotatedLogBytes
			res.JournalArchiveBytes = sys.JournalArchiveBytes
			res.SystemTrashBytes = sys.AptBytes + sys.TmpBytes + sys.RotatedLogBytes + sys.JournalArchiveBytes
		}
	}
	return res
}

func runCleanup(cleanPanel, cleanSystem bool) (map[string]any, error) {
	if !cleanPanel && !cleanSystem {
		return nil, errors.New("请至少勾选一项清理内容")
	}
	var panelFreed, sysFreed int64
	if cleanPanel {
		p1, p2, p3, p4 := scanOrCleanPanelCache(true)
		panelFreed = p1 + p2 + p3 + p4
	}
	if cleanSystem {
		if out, err := maintExec(60*time.Second, "sys-clean", strconv.Itoa(getLogRetentionDays())); err == nil && strings.TrimSpace(out) != "" {
			var sys struct {
				FreedBytes int64 `json:"freedBytes"`
			}
			if json.Unmarshal([]byte(out), &sys) == nil {
				sysFreed = sys.FreedBytes
			}
		}
	}
	return map[string]any{
		"panelFreedBytes":  panelFreed,
		"systemFreedBytes": sysFreed,
		"totalFreedBytes":  panelFreed + sysFreed,
		"scan":             scanCleanup(),
	}, nil
}
