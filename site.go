package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

func publish(c Config) (string, error) {
	return publishSite(c.Site, c.Title, c.Description)
}

func publishSite(siteStyle, title, description string) (string, error) {
	id := token()
	dir := "public/" + id
	if e := os.MkdirAll(dir, 0750); e != nil {
		return "", e
	}
	page, err := templatePageFields(siteStyle, title, description)
	if err != nil {
		return "", err
	}
	return id, atomic(dir+"/index.html", page, 0640)
}

func templateMatches(id string, c Config) bool {
	return templateSiteMatches(id, c.Site, c.Title, c.Description)
}

func templateSiteMatches(id, siteStyle, title, description string) bool {
	actual, err := os.ReadFile("public/" + id + "/index.html")
	if err != nil {
		return false
	}
	expected, err := templatePageFields(siteStyle, title, description)
	return err == nil && bytes.Equal(actual, expected)
}

func templatePage(c Config) ([]byte, error) {
	return templatePageFields(c.Site, c.Title, c.Description)
}

func templatePageFields(siteStyle, title, description string) ([]byte, error) {
	var b bytes.Buffer
	data := struct {
		Site        string
		Title       string
		Description string
	}{Site: siteStyle, Title: title, Description: description}
	e := template.Must(template.New("page").Parse(`<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}}</title><style>body{margin:0;background:#f8f4ea;color:#203d36;font:18px/1.8 Georgia,serif}main{margin:auto;max-width:970px;padding:6vw}header{border-bottom:1px solid;padding-bottom:24px;letter-spacing:4px}h1{font-size:clamp(40px,7vw,100px);line-height:1.15;margin:10vh 0 30px}p{white-space:pre-wrap;max-width:46em}svg{width:100%;margin-top:5vh}{{if eq .Site "journal"}}body{background:#162338;color:#ffd99f}main{max-width:760px}{{end}}</style><main><header>{{if eq .Site "studio"}}FIELD STUDIO{{else}}DAILY JOURNAL{{end}}</header><h1>{{.Title}}</h1><p>{{.Description}}</p><svg viewBox="0 0 900 230" fill="currentColor"><circle cx="640" cy="81" r="56" fill="#ed8e63"/><path opacity=".35" d="M0 120Q250 230 400 90T900 150V230H0Z"/><path d="M0 175Q190 40 395 160T900 125V230H0Z"/></svg></main></html>`)).Execute(&b, data)
	if e != nil {
		return nil, e
	}
	return b.Bytes(), nil
}

func unpackSite(r io.Reader, kind string) (string, error) {
	if strings.EqualFold(strings.TrimSpace(kind), "html") {
		return unpackHTML(r)
	}
	return unpack(r)
}

func unpackHTML(r io.Reader) (id string, err error) {
	const maxHTML = 16 << 20
	data, e := io.ReadAll(io.LimitReader(r, maxHTML+1))
	if e != nil {
		return "", readLimitedError(e)
	}
	if len(data) > maxHTML {
		return "", errors.New("单个 HTML 文件不能超过 16 MiB")
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return "", errors.New("请上传 UTF-8 编码的 HTML 文本文件")
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))
	if len(trimmed) == 0 {
		return "", errors.New("HTML 文件不能为空")
	}
	if bytes.HasPrefix(trimmed, []byte("PK\x03\x04")) || bytes.HasPrefix(trimmed, []byte("\x7fELF")) {
		return "", errors.New("文件内容不是有效的 HTML")
	}
	if !bytes.Contains(trimmed, []byte("<")) || !bytes.Contains(trimmed, []byte(">")) {
		return "", errors.New("请上传有效的 HTML 文件")
	}
	id = token()
	dir := "public/" + id
	if e = os.MkdirAll(dir, 0750); e != nil {
		return "", e
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dir)
		}
	}()
	if e = atomic(dir+"/index.html", data, 0640); e != nil {
		return "", e
	}
	return id, nil
}

func unpack(r io.Reader) (id string, err error) {
	data, e := io.ReadAll(r)
	if e != nil {
		return "", readLimitedError(e)
	}
	z, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil || len(z.File) > 4000 {
		return "", errors.New("ZIP 无效或超过 4000 个文件")
	}
	id = token()
	dir := "public/" + id
	if e = os.MkdirAll(dir, 0750); e != nil {
		return "", e
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dir)
		}
	}()
	left := int64(200 << 20)
	for _, f := range z.File {
		name := strings.TrimSuffix(f.Name, "/")
		if !filepath.IsLocal(name) || strings.ContainsAny(name, "\\:") || strings.HasPrefix(name, ".") || strings.Contains(name, "/.") {
			return "", errors.New("拒绝隐藏文件或不安全路径")
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if !f.Mode().IsRegular() || f.UncompressedSize64 > uint64(left) {
			return "", errors.New("仅接受普通文件，解压总量上限 200 MiB")
		}
		dst := filepath.Join(dir, name)
		if e = os.MkdirAll(filepath.Dir(dst), 0750); e != nil {
			return "", e
		}
		src, e := f.Open()
		if e != nil {
			return "", e
		}
		out, e := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0640)
		if e != nil {
			src.Close()
			return "", e
		}
		n, e := io.Copy(out, io.LimitReader(src, left+1))
		src.Close()
		ce := out.Close()
		left -= n
		if e != nil || ce != nil || left < 0 {
			return "", errors.New("ZIP 解压失败")
		}
	}
	if !exists(dir + "/index.html") {
		return "", errors.New("ZIP 根目录需要 index.html")
	}
	return id, nil
}

func gcPublic(keep ...string) {
	entries, err := os.ReadDir("public")
	if err != nil {
		return
	}
	protected := map[string]bool{}
	for _, k := range keep {
		if k != "" {
			protected[k] = true
		}
	}
	cutoff := time.Now().Add(-10 * time.Minute)
	for _, ent := range entries {
		if !ent.IsDir() || protected[ent.Name()] || !match("[a-f0-9]{48}", ent.Name()) {
			continue
		}
		if info, err := ent.Info(); err == nil && info.ModTime().Before(cutoff) {
			_ = os.RemoveAll(filepath.Join("public", ent.Name()))
		}
	}
}
