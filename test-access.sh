#!/usr/bin/env bash
# Exercise the real CLI functions and compiled wizard without touching /etc or systemd.
set -euo pipefail
cd "$(dirname "$0")"
panel=${1:?pass the native panel executable}
work=$(mktemp -d)
home=$work
envfile=$work/panel.env
trap 'rm -rf -- "$work"' EXIT
sed -n '/^read_access() {/,/^case "/ { /^case "/!p; }' navie > "$work/functions"
source "$work/functions"
as_panel() { shift; NAVIE_HOME="$home" "$panel" "$@"; }
systemctl() { return 0; }
sleep() { :; }
curl() {
  while [[ $# -gt 1 ]]; do shift; done
  case "$1" in
    http://127.0.0.1:7891/|http://10.1.2.3:7892/|http://127.0.0.1:7891/panel-test/) echo '<div id="app"></div>' ;;
    *) return 7 ;;
  esac
}
echo NAVIE_ADDR=127.0.0.1:7891 > "$envfile"
switch_access new <<< $'1\n7891\nadmin.example.org:8888'
grep -qx 'NAVIE_PROXY_HOST=admin.example.org:8888' "$envfile"
switch_access <<< '0'
grep -qx 'NAVIE_PROXY_HOST=admin.example.org:8888' "$envfile"
switch_access <<< $'2\n10.1.2.3\n\n7892\nHTTP'
grep -qx 'NAVIE_HTTP_IP=1' "$envfile"
if switch_access local 7000; then
  echo 'Expected failed probe on port 7000' >&2
  exit 1
fi
grep -qx 'NAVIE_ADDR=10.1.2.3:7892' "$envfile"
grep -qx 'NAVIE_HTTP_IP=1' "$envfile"
switch_access local
[[ $(cat "$envfile") == NAVIE_ADDR=127.0.0.1:7891 ]]
# Exercise custom panel path probing using a real temporary panel.db.
printf 'test-admin-password' | NAVIE_HOME="$home" "$panel" reset
python3 -c 'import sqlite3, sys; c=sqlite3.connect(sys.argv[1]); c.execute("INSERT OR REPLACE INTO kv VALUES(?,?)", ("panel_path","/panel-test/")); c.commit()' "$home/panel.db"
switch_access local 7891 | grep -q 'http://127.0.0.1:7891/panel-test/'
echo 'Access switch and rollback passed'
