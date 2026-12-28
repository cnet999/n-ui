package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAccessMenu(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
		fresh             bool
	}{
		{"first install", "\n\n\n", "NAVIE_ADDR=127.0.0.1:7891\n", true},
		{"upgrade retains settings", "\n", "", false},
		{"custom SSH port", "1\n8900\n\n", "NAVIE_ADDR=127.0.0.1:8900\n", false},
		{"Lucky original host", "1\n\npanel.example.org:8888\n", "NAVIE_ADDR=127.0.0.1:7891\nNAVIE_PROXY_HOST=panel.example.org:8888\n", true},
		{"IP with confirmation", "2\n10.2.3.4\n\n\nHTTP\n", "NAVIE_ADDR=10.2.3.4:7891\nNAVIE_HOST=10.2.3.4\nNAVIE_HTTP_IP=1\n", true},
		{"NAT", "2\n10.2.3.4\n192.0.2.1\n8060\nHTTP\n", "NAVIE_ADDR=10.2.3.4:8060\nNAVIE_HOST=192.0.2.1\nNAVIE_HTTP_IP=1\n", false},
		{"cancel plaintext", "2\n10.2.3.4\n\n\nno\n0\n", "", false},
		{"bad port then retry", "1\n65536\n\n1\n7892\n\n", "NAVIE_ADDR=127.0.0.1:7892\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var args []string
			if tc.fresh {
				args = []string{"new"}
			}
			var prompts strings.Builder
			a, e := accessCommand(args, strings.NewReader(tc.input), &prompts)
			if e != nil {
				t.Fatal(e, prompts.String())
			}
			if a.addr == "" && tc.want == "" {
				return
			}
			if a.environment() != tc.want {
				t.Errorf("got %q, want %q", a.environment(), tc.want)
			}
		})
	}
}

func TestAccessGuards(t *testing.T) {
	for _, args := range [][]string{
		{"ip", "0.0.0.0"}, {"ip", "::"}, {"ip", "127.0.0.1"}, {"ip", "10.2.3.4", "7891", "oops"},
		{"ip", "10.2.3.4"}, {"proxy", "example.org:65536"}, {"proxy", "https://example.org"},
		{"local", "8080\nNAVIE_HOST=foo"}, {"public", "9000", "example.org", "/foo", "/bad path"},
		{"public", "9000", "example.org", "/missing-cert.pem", "/missing-key.pem"},
	} {
		if _, e := accessCommand(args, strings.NewReader(""), io.Discard); e == nil {
			t.Errorf("accepted %q without valid input", args)
		}
	}
	for _, c := range []panelAccess{
		{addr: "0.0.0.0:7891", host: "10.2.3.4", httpIP: true},
		{addr: "10.2.3.4:7891", host: "10.2.3.4"},
		{addr: "10.2.3.4:7891", httpIP: true},
		{addr: "10.2.3.4:7891", httpIP: true, host: "10.2.3.4", cert: "cert.pem"},
	} {
		if _, e := c.transport(false); e == nil {
			t.Errorf("failed to block %+v", c)
		}
	}
	old := local
	local = false
	t.Cleanup(func() { local = old })
	t.Setenv("NAVIE_HOST", "10.2.3.4")
	t.Setenv("NAVIE_PROXY_HOST", "unrelated.example.org")
	if !allowedHost("10.2.3.4:7891") || allowedHost("unrelated.example.org") || allowedHost("localhost:7891") {
		t.Fatal("direct IP host filtering")
	}
}

func TestMenuTLS(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	// Use a slash-rooted path on the current volume, as on the target host.
	dir = filepath.ToSlash(strings.TrimPrefix(dir, filepath.VolumeName(dir)))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, kind string, b []byte) {
		t.Helper()
		if e := os.WriteFile(name, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("key.pem", "EC PRIVATE KEY", private)
	makeCert := func(until time.Time) {
		t.Helper()
		cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"admin.example.org"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: until}
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		write("cert.pem", "CERTIFICATE", der)
	}
	makeCert(time.Now().Add(time.Hour))
	input := "3\n\nadmin.example.org\n" + dir + "/cert.pem\n" + dir + "/key.pem\n"
	var msg strings.Builder
	a, e := accessCommand([]string{"new"}, strings.NewReader(input), &msg)
	if e != nil || a.addr != "0.0.0.0:9443" || a.host != "admin.example.org" {
		t.Fatal(a, e, msg.String())
	}
	if cfg, e := a.transport(false); e != nil || cfg == nil {
		t.Fatal(e)
	}
	a.host = "wrong.example.org"
	if _, e := a.transport(true); e == nil {
		t.Fatal("wrong hostname")
	}
	a.host = "192.0.2.1"
	if _, e := a.transport(true); e != nil {
		t.Fatal(e)
	}
	makeCert(time.Now().Add(-time.Hour))
	if _, e := a.transport(true); e == nil {
		t.Fatal("expired certificate")
	}
}
