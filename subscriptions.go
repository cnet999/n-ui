package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Subscription URLs live outside the panel prefix so moving the admin UI does not break clients.
const subscriptionPrefix = "/s/"

func subscriptionPath(id string, rotate bool) (string, error) {
	cfg, err := current()
	if err != nil {
		return "", err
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
	err = db.QueryRow("SELECT token FROM subscriptions WHERE account_id=?", id).Scan(&key)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if key == "" || rotate {
		var secret [32]byte
		if _, err = rand.Read(secret[:]); err != nil {
			return "", err
		}
		key = hex.EncodeToString(secret[:])
		_, err = db.Exec("INSERT INTO subscriptions(account_id,token) VALUES(?,?) ON CONFLICT(account_id) DO UPDATE SET token=excluded.token", id, key)
		if err != nil {
			return "", err
		}
	}
	return subscriptionPrefix + key, nil
}

func clashProfile(c Config, a Account) string {
	quote := func(s string) string { b, _ := json.Marshal(s); return string(b) }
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
	var names []string
	for _, p := range protocols {
		name := quote(label + " · " + strings.ToUpper(p))
		names = append(names, name)
		fmt.Fprintf(&out, "  - name: %s\n    type: naive\n    server: %s\n    port: %d\n    username: %s\n    password: %s\n    protocol: %s\n", name, quote(c.Domain), c.Port, quote(a.Name), quote(a.Password), p)
	}
	fmt.Fprintf(&out, "proxy-groups:\n  - name: n-ui\n    type: select\n    proxies: [%s]\nrules:\n  - MATCH,n-ui\n", strings.Join(names, ", "))
	return out.String()
}

func serveSubscription(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil && !local {
		http.Error(w, "请通过 HTTPS 或同机 HTTPS 反代访问订阅", http.StatusForbidden)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, subscriptionPrefix)
	if r.Method != http.MethodGet || len(key) != 64 {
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
			w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
			w.Header().Set("Referrer-Policy", "no-referrer")
			fmt.Fprint(w, clashProfile(cfg, a))
			return
		}
	}
	http.NotFound(w, r)
}
