package main

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type Release struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		Name, Digest string
		URL          string `json:"browser_download_url"`
	}
}

func download(rawURL string, max int64) ([]byte, error) {
	if !strings.HasPrefix(rawURL, "https://") {
		return nil, errors.New("仅允许 HTTPS 下载来源")
	}
	client := http.Client{
		Timeout: 3 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("重定向次数过多")
			}
			if req.URL.Scheme != "https" {
				return errors.New("拒绝非 HTTPS 重定向降级")
			}
			return nil
		},
	}
	res, e := client.Get(rawURL)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("上游响应 %d", res.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, max+1))
	if int64(len(b)) > max {
		return nil, errors.New("下载过大")
	}
	return b, e
}

func releases() ([]string, error) {
	data, e := download("https://api.github.com/repos/klzgrad/forwardproxy/releases?per_page=100", 6<<20)
	if e != nil {
		return nil, e
	}
	var v []Release
	if e = json.Unmarshal(data, &v); e != nil {
		return nil, e
	}
	out := []string{}
	for _, r := range v {
		if tagOK(r.Tag) {
			out = append(out, r.Tag)
		}
	}
	return out, nil
}

func tagOK(t string) bool { return match("v[0-9]+[.][0-9]+[.][0-9]+-naive[0-9]*", t) }

func arch(b []byte) (string, error) {
	f, e := elf.NewFile(bytes.NewReader(b))
	if e != nil {
		return "", errors.New("无效的 Linux ELF 核心")
	}
	switch f.Machine {
	case elf.EM_AARCH64:
		return "arm64", nil
	case elf.EM_X86_64:
		return "amd64", nil
	}
	return "", errors.New("不支持该架构")
}

func selectAsset(r Release, goarch string) (name, url, assetDigest string, ok bool) {
	archSpecific := "caddy-forwardproxy-naive-linux-" + goarch + ".tar.xz"
	for _, a := range r.Assets {
		if a.Name == archSpecific {
			return a.Name, a.URL, a.Digest, true
		}
	}
	if goarch == "amd64" {
		for _, a := range r.Assets {
			if a.Name == "caddy-forwardproxy-naive.tar.xz" {
				return a.Name, a.URL, a.Digest, true
			}
		}
	}
	return "", "", "", false
}

func resolveTagCommit(tag string) (string, error) {
	b, e := download("https://api.github.com/repos/klzgrad/forwardproxy/git/ref/tags/"+tag, 1<<20)
	if e != nil {
		return "", e
	}
	var ref struct {
		Object struct {
			Type string `json:"type"`
			SHA  string `json:"sha"`
			URL  string `json:"url"`
		} `json:"object"`
	}
	if e = json.Unmarshal(b, &ref); e != nil {
		return "", e
	}
	sha := ref.Object.SHA
	if ref.Object.Type == "tag" && strings.HasPrefix(ref.Object.URL, "https://api.github.com/repos/klzgrad/forwardproxy/git/tags/") {
		tb, e := download(ref.Object.URL, 1<<20)
		if e != nil {
			return "", e
		}
		var tagObj struct {
			Object struct {
				SHA string `json:"sha"`
			} `json:"object"`
		}
		if e = json.Unmarshal(tb, &tagObj); e != nil {
			return "", e
		}
		sha = tagObj.Object.SHA
	}
	if !match("[a-f0-9]{40}", sha) {
		return "", errors.New("无法解析标签对应的提交哈希")
	}
	return sha, nil
}

func official(tag string, update func(string)) ([]byte, error) {
	if !tagOK(tag) {
		return nil, errors.New("版本格式不正确")
	}
	if update != nil {
		update("正在获取版本信息…")
	}
	b, e := download("https://api.github.com/repos/klzgrad/forwardproxy/releases/tags/"+tag, 2<<20)
	if e != nil {
		return nil, e
	}
	var r Release
	if json.Unmarshal(b, &r) != nil || r.Tag != tag {
		return nil, errors.New("版本不一致")
	}
	if _, dlURL, assetDigest, ok := selectAsset(r, runtime.GOARCH); ok {
		if !strings.HasPrefix(dlURL, "https://github.com/klzgrad/forwardproxy/releases/download/"+tag+"/") {
			return nil, errors.New("下载来源异常")
		}
		if assetDigest != "" {
			if update != nil {
				update("正在下载官方预编译核心…")
			}
			data, e := download(dlURL, 64<<20)
			if e != nil {
				return nil, e
			}
			if assetDigest != "sha256:"+digest(data) {
				return nil, errors.New("官方核心 SHA-256 校验失败，已中止")
			}
			cmd := exec.Command("tar", "-xJO", "-f", "-", "caddy-forwardproxy-naive/caddy")
			cmd.Stdin = bytes.NewReader(data)
			bin, e := cmd.Output()
			if e != nil {
				return nil, errors.New("核心解包失败")
			}
			platform, e := arch(bin)
			if e != nil {
				return nil, e
			}
			if platform == runtime.GOARCH {
				return bin, nil
			}
		} else {
			log.Printf("release %s 缺少官方 SHA-256 摘要，转入本机源码编译", tag)
		}
	}
	return buildCore(tag, update)
}

// Resolve the toolchain only on the fallback path. Never replace the system Go.
func compiler(tmp string) (string, error) {
	if v, e := command(10*time.Second, "go", "env", "GOVERSION"); e == nil && strings.HasPrefix(v, "go1.") {
		var minor int
		fmt.Sscanf(v, "go1.%d", &minor)
		if minor >= 24 {
			return exec.LookPath("go")
		}
	}
	index, e := download("https://go.dev/dl/?mode=json", 4<<20)
	if e != nil {
		return "", e
	}
	var releases []struct {
		Stable bool
		Files  []struct{ Filename, Arch, OS, Kind, SHA256 string }
	}
	if e = json.Unmarshal(index, &releases); e != nil {
		return "", e
	}
	for _, v := range releases {
		if !v.Stable {
			continue
		}
		for _, f := range v.Files {
			if f.Arch != runtime.GOARCH || f.OS != "linux" || f.Kind != "archive" || !match("go[0-9.]+[.]linux-(amd64|arm64)[.]tar[.]gz", f.Filename) {
				continue
			}
			data, e := download("https://go.dev/dl/"+f.Filename, 160<<20)
			if e != nil {
				return "", e
			}
			if digest(data) != f.SHA256 {
				return "", errors.New("Go 工具链校验失败")
			}
			cmd := exec.Command("tar", "-xzf", "-", "-C", tmp)
			cmd.Stdin = bytes.NewReader(data)
			if e = cmd.Run(); e != nil {
				return "", e
			}
			return filepath.Join(tmp, "go", "bin", "go"), nil
		}
	}
	return "", errors.New("未找到适用的 Go 工具链")
}

func buildCoreArgs(ver, commitSHA, output string) []string {
	return []string{
		"run", "github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.5",
		"build", ver,
		"--with", "github.com/caddyserver/forwardproxy@caddy2=github.com/klzgrad/forwardproxy@" + commitSHA,
		"--output", output,
	}
}

func buildCore(tag string, update func(string)) ([]byte, error) {
	if update != nil {
		update("正在解析源码提交并准备 Go 工具链…")
	}
	commitSHA, e := resolveTagCommit(tag)
	if e != nil {
		return nil, fmt.Errorf("解析版本提交失败：%w", e)
	}
	// Build inside NAVIE_HOME instead of /tmp to avoid small RAM-backed tmpfs limits.
	tmp, e := os.MkdirTemp(".", "build-")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(tmp)
	_ = os.Chmod(tmp, 0700)
	absTmp, e := filepath.Abs(tmp)
	if e != nil {
		return nil, e
	}
	goTool, e := compiler(absTmp)
	if e != nil {
		return nil, e
	}
	if update != nil {
		update("正在本机编译核心（可能需要数分钟）…")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	ver := strings.Split(tag, "-")[0]
	outBin := filepath.Join(absTmp, "caddy")
	cmd := exec.CommandContext(ctx, goTool, buildCoreArgs(ver, commitSHA, outBin)...)
	cmd.Dir = absTmp
	cmd.Env = append(os.Environ(),
		"CGO_ENABLED=0",
		"GOTOOLCHAIN=auto",
		"GOPATH="+filepath.Join(absTmp, "gopath"),
		"GOCACHE="+filepath.Join(absTmp, "gocache"),
		"PATH="+filepath.Join(absTmp, "go", "bin")+":"+os.Getenv("PATH"),
	)
	if out, e := cmd.CombinedOutput(); e != nil {
		tail := strings.TrimSpace(string(out))
		if len(tail) > 400 {
			tail = tail[len(tail)-400:]
		}
		log.Printf("buildCore(%s) failed: %v\n%s", tag, e, tail)
		return nil, errors.New("本机编译失败，请检查 Go 工具链、网络、内存和 journalctl -u navie 日志")
	}
	info, e := command(time.Minute, goTool, "version", "-m", outBin)
	if e != nil || !strings.Contains(info, "github.com/caddyserver/caddy/v2\t"+ver+"\t") || !strings.Contains(info, "github.com/klzgrad/forwardproxy") {
		return nil, errors.New("构建版本不匹配")
	}
	return os.ReadFile(outBin)
}

func startInstall(r *http.Request) (any, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("请在目标 Linux 服务器安装核心")
	}
	tag := strings.TrimSpace(r.URL.Query().Get("tag"))
	var preloaded []byte
	if tag == "custom" {
		bin, e := io.ReadAll(r.Body)
		if e != nil {
			return nil, readLimitedError(e)
		}
		if digest(bin) != strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sha"))) {
			return nil, errors.New("SHA-256 不匹配")
		}
		a, e := arch(bin)
		if e != nil || a != runtime.GOARCH {
			return nil, errors.New("核心架构不匹配")
		}
		preloaded = bin
		tag = "custom-" + digest(bin)[:10]
	} else if !tagOK(tag) {
		return nil, errors.New("版本格式不正确")
	}
	return startTask("install", "准备安装核心…", func(update func(string)) (any, error) {
		bin := preloaded
		var e error
		if bin == nil {
			bin, e = official(tag, update)
			if e != nil {
				return nil, e
			}
			a, e := arch(bin)
			if e != nil || a != runtime.GOARCH {
				return nil, errors.New("核心架构不匹配")
			}
		}
		if update != nil {
			update("正在校验并切换核心…")
		}
		return "ok", installBinary(tag, bin)
	})
}

func installBinary(tag string, bin []byte) error {
	lock.Lock()
	defer lock.Unlock()
	const live = "core/caddy"
	if exists(conf) {
		if _, err := recoverApply(false); err != nil {
			return err
		}
	}
	if e := atomic("core/staged", bin, 0750); e != nil {
		return e
	}
	if e := service("inspect"); e != nil {
		return errors.New("核心无法执行或未包含 forward_proxy 插件")
	}
	old := exists(live)
	configured := exists(conf)
	wasRunning := running()
	if configured {
		err := withSyncLock(func() error {
			data, e := os.ReadFile(conf)
			if e != nil {
				return e
			}
			if e = atomic("core/backup.conf", data, 0640); e != nil {
				return e
			}
			if e = service("validate"); e != nil {
				return errors.New("新核心不兼容现有配置")
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	if old {
		if e := atomicCopy(live, "core/backup", 0750); e != nil {
			return e
		}
	}
	if e := os.Rename("core/staged", live); e != nil {
		return e
	}
	var e error
	if configured && wasRunning {
		var c Config
		c, e = current()
		if e == nil {
			if e = service("restart"); e == nil {
				e = health(c)
				if e != nil && c.Cert == "auto" && running() && tcpReachable(c.Port) && isTLSPendingErr(e) {
					e = nil
				}
			}
		}
	}
	if e == nil {
		e = set("version", tag)
	}
	if e == nil {
		invalidateExpiryCache()
		return nil
	}
	if !old {
		_ = os.Remove(live)
		return e
	}
	re := atomicCopy("core/backup", live, 0750)
	if configured && wasRunning && re == nil {
		re = withSyncLock(func() error {
			return atomicCopy("core/backup.conf", conf, 0640)
		})
		if re == nil {
			re = service("restart")
		}
		if re == nil {
			if c, ce := current(); ce == nil {
				re = health(c)
				if re != nil && c.Cert == "auto" && running() && tcpReachable(c.Port) && isTLSPendingErr(re) {
					re = nil
				}
			} else {
				re = ce
			}
		}
	}
	invalidateExpiryCache()
	if re != nil {
		return fmt.Errorf("升级异常 %v，回滚失败 %v", e, re)
	}
	return fmt.Errorf("升级异常 %v，已回滚", e)
}

func atomicCopy(from, to string, mode os.FileMode) error {
	b, e := os.ReadFile(from)
	if e != nil {
		return e
	}
	return atomic(to, b, mode)
}
