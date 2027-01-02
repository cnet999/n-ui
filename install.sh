#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || {
  echo '请使用 sudo bash install.sh'
  exit 1
}
. /etc/os-release
[[ $ID == debian || $ID == ubuntu ]] && [[ -d /run/systemd/system ]] || {
  echo '需要 Debian / Ubuntu + systemd'
  exit 1
}
arch=$(dpkg --print-architecture)
[[ $arch == amd64 || $arch == arm64 ]] || exit 1
sha256sum -c SHA256SUMS
has_dep() {
  local pkg=$1 check=$2 status
  status=$(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null || true)
  if [[ $status == 'install ok installed' ]]; then
    return 0
  fi
  if [[ $check == /* ]]; then
    [[ -s $check ]]
  else
    command -v "$check" >/dev/null 2>&1
  fi
}
missing_pkgs=()
for pair in \
  'ca-certificates:/etc/ssl/certs/ca-certificates.crt' \
  'curl:curl' \
  'openssl:openssl' \
  'sudo:sudo' \
  'xz-utils:xz' \
  'iproute2:ss' \
  'socat:socat'; do
  pkg=${pair%%:*}
  check=${pair#*:}
  if ! has_dep "$pkg" "$check"; then
    missing_pkgs+=("$pkg")
  fi
done
if (( ${#missing_pkgs[@]} > 0 )); then
  echo "正在安装缺失依赖：${missing_pkgs[*]}"
  apt-get update || echo '提示：部分 apt 软件源更新失败，尝试继续安装所需依赖…' >&2
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing_pkgs[@]}"
fi
for u in navie navie-core; do
  if ! id "$u" > /dev/null 2>&1; then
    useradd -r -U -d "/var/lib/$u" -s /usr/sbin/nologin "$u"
  elif [[ $(getent passwd "$u" | cut -d: -f6,7) != "/var/lib/$u:/usr/sbin/nologin" ]]; then
    echo "已有同名账号 $u，请先检查"
    exit 1
  fi
done
install -d -m 0750 -o navie -g navie /var/lib/navie{,/core,/public,/certs}
install -d -m 0750 -o navie-core -g navie-core /var/lib/navie-core
install -d -m 0750 -g navie /etc/navie /etc/navie/certs
if [[ ! -d /etc/navie/panel ]]; then
  install -d -m 0750 -o root -g navie /etc/navie/panel
fi
install -d -m 0755 -o root -g root /usr/local/lib/navie
install -m 0755 -o root -g root "navie-linux-$arch" /usr/local/lib/navie/panel
install -m 0755 -o root -g root maint /usr/local/lib/navie/maint
install -m 0755 -o root -g root naive /usr/local/sbin/naive
ln -sf /usr/local/sbin/naive /usr/local/sbin/navie
install -m 0755 -o root -g root n-ui /usr/local/sbin/n-ui
install -m 0755 -o root -g root renew /usr/local/lib/navie/renew
install -m 0644 navie*.service navie*.timer /etc/systemd/system/
access_state=existing
if [[ ! -f /etc/navie/panel.env ]]; then
  access_state=new
  install -m 0600 /dev/null /etc/navie/panel.env
  echo 'NAVIE_ADDR=127.0.0.1:7891' > /etc/navie/panel.env
fi
chmod 0600 /etc/navie/panel.env
cat > /etc/sudoers.d/navie.tmp << 'EOF'
navie ALL=(root) NOPASSWD: /usr/bin/systemctl start navie-core.service, /usr/bin/systemctl stop navie-core.service, /usr/bin/systemctl restart navie-core.service, /usr/bin/systemctl reload navie-core.service, /usr/bin/systemctl reload-or-restart navie-core.service, /usr/bin/systemctl start navie-check.service, /usr/bin/systemctl start navie-inspect.service, /usr/bin/systemctl start navie-validate.service, /usr/local/lib/navie/maint
EOF
chmod 0440 /etc/sudoers.d/navie.tmp
visudo -cf /etc/sudoers.d/navie.tmp
mv /etc/sudoers.d/navie.tmp /etc/sudoers.d/navie
systemctl daemon-reload
if [[ ! -s /var/lib/navie/panel.db ]]; then
  admin_user="adm_$(openssl rand -hex 3)"
  pw=$(openssl rand -hex 16)
  printf '%s' "$pw" | runuser -u navie -- env NAVIE_HOME=/var/lib/navie /usr/local/lib/navie/panel reset -u "$admin_user"
  echo "初始管理员用户名（请立即保存） $admin_user"
  echo "初始管理员口令（请立即保存）   $pw"
else
  cur_user=$(runuser -u navie -- env NAVIE_HOME=/var/lib/navie /usr/local/lib/navie/panel user 2>/dev/null || echo 'admin')
  echo "保留现有数据库，当前管理员用户名：$cur_user（可在「面板设置」或运行 sudo naive reset 修改）"
fi
chmod 0600 /var/lib/navie/panel.db
chmod 0600 /var/lib/navie/panel.db-wal /var/lib/navie/panel.db-shm 2>/dev/null || true
ss -ltn '( sport = :80 or sport = :443 or sport = :7891 )'
systemctl enable navie-core.service navie.service
if runuser -u navie -- env NAVIE_HOME=/var/lib/navie /usr/local/lib/navie/panel has-dns-cert >/dev/null 2>&1; then
  systemctl enable --now navie-renew.timer
else
  systemctl disable --now navie-renew.timer 2>/dev/null || true
fi
/usr/local/sbin/naive install-access "$access_state"
echo '安装完成。运行 sudo n-ui 打开交互管理菜单，sudo naive status 查看当前地址；如需 DNS 自动签发或源码编译核心请运行 sudo naive tools。'
