package main

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"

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

func download(url string, max int64) ([]byte, error) {
	client := http.Client{Timeout: 3 * time.Minute}
	res, e := client.Get(url)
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
	var out []string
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
func official(tag string) ([]byte, error) {
	if !tagOK(tag) {
		return nil, errors.New("版本格式不正确")
	}
	b, e := download("https://api.github.com/repos/klzgrad/forwardproxy/releases/tags/"+tag, 2<<20)
	if e != nil {
		return nil, e
	}
	var r Release
	if json.Unmarshal(b, &r) != nil || r.Tag != tag {
		return nil, errors.New("版本不一致")
	}
	for _, a := range r.Assets {
		if a.Name != "caddy-forwardproxy-naive.tar.xz" && a.Name != "caddy-forwardproxy-naive-linux-"+runtime.GOARCH+".tar.xz" {
			continue
		}
		if !strings.HasPrefix(a.URL, "https://github.com/klzgrad/forwardproxy/releases/download/"+tag+"/") {
			return nil, errors.New("下载来源异常")
		}
		data, e := download(a.URL, 64<<20)
		if e != nil {
			return nil, e
		}
		if a.Digest != "sha256:"+digest(data) {
			return nil, errors.New("上游未提供摘要或校验失败，已中止")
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
	}
	return buildCore(tag)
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
			return tmp + "/go/bin/go", nil
		}
	}
	return "", errors.New("未找到适用的 Go 工具链")
}
func buildCore(tag string) ([]byte, error) {
	tmp, e := os.MkdirTemp("", "navie-build-")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(tmp)
	goTool, e := compiler(tmp)
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	ver := strings.Split(tag, "-")[0]
	cmd := exec.CommandContext(ctx, goTool, "run", "github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.5", "build", ver, "--with", "github.com/caddyserver/forwardproxy=github.com/klzgrad/forwardproxy@"+tag, "--output", tmp+"/caddy")
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=auto", "PATH="+tmp+"/go/bin:"+os.Getenv("PATH"))
	if e = cmd.Run(); e != nil {
		return nil, errors.New("本机编译失败，请检查 Go 工具链、网络和内存")
	}
	info, e := command(time.Minute, goTool, "version", "-m", tmp+"/caddy")
	if e != nil || !strings.Contains(info, "github.com/caddyserver/caddy/v2\t"+ver+"\t") || !strings.Contains(info, "github.com/klzgrad/forwardproxy") {
		return nil, errors.New("构建版本不匹配")
	}
	return os.ReadFile(tmp + "/caddy")
}
func install(r *http.Request) error {
	if runtime.GOOS != "linux" {
		return errors.New("请在目标 Linux 服务器安装核心")
	}
	tag := r.URL.Query().Get("tag")
	var bin []byte
	var e error
	if tag == "custom" {
		bin, e = io.ReadAll(r.Body)
		if e == nil && digest(bin) != r.URL.Query().Get("sha") {
			return errors.New("SHA-256 不匹配")
		}
		tag = "custom-" + digest(bin)[:10]
	} else {
		bin, e = official(tag)
	}
	if e != nil {
		return e
	}
	a, e := arch(bin)
	if e != nil || a != runtime.GOARCH {
		return errors.New("核心架构不匹配")
	}
	const live = "core/caddy"
	if e = atomic("core/staged", bin, 0750); e != nil {
		return e
	}
	if e = service("inspect"); e != nil {
		return errors.New("核心无法执行或未包含 forward_proxy 插件")
	}
	old := exists(live)
	configured := exists(conf)
	if configured {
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
	}
	if old {
		if e = atomicCopy(live, "core/backup", 0750); e != nil {
			return e
		}
	}
	if e = os.Rename("core/staged", live); e != nil {
		return e
	}
	if configured {
		if e = service("restart"); e == nil {
			e = health(current())
		}
	}
	if e == nil {
		e = set("version", tag)
	}
	if e == nil {
		return nil
	}
	if !old {
		_ = os.Remove(live)
		return e
	}
	re := atomicCopy("core/backup", live, 0750)
	if configured && re == nil {
		re = atomicCopy("core/backup.conf", conf, 0640)
		if re == nil {
			re = service("restart")
		}
		if re == nil {
			re = health(current())
		}
	}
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
