#!/usr/bin/env bash
# mypanel 1.2.0 — download the matching native release, then run its installer.
set -euo pipefail

deploy() (
  local version=1.2.0 arch expected file dir
  local -a elevate=()
  if [[ ! -r /etc/os-release || ! -d /run/systemd/system ]]; then
    echo '请使用已启动 systemd 的 Debian 或 Ubuntu 服务器。' >&2
    exit 1
  fi
  . /etc/os-release
  case "${ID:-}" in
    debian | ubuntu) ;;
    *) echo '仅支持 Debian 和 Ubuntu。' >&2; exit 1 ;;
  esac
  arch=$(dpkg --print-architecture)
  case "$arch" in
    amd64) expected=47dcdaa167981634aac9a1edfb8607ac40013e315ff2d24c08d094292b55b710 ;;
    arm64) expected=de736402e2dc85441abf24108077e15c12ab619ad121b43c8cb0dad59de60998 ;;
    *) echo "暂不支持 $arch" >&2; exit 1 ;;
  esac
  if (( EUID != 0 )); then
    command -v sudo >/dev/null || { echo '请使用 root 或安装 sudo。' >&2; exit 1; }
    elevate=(sudo)
  fi
  file="navie-linux-$arch.tar.gz"
  dir=$(mktemp -d)
  trap 'rm -rf -- "$dir"' EXIT
  cd "$dir"
  echo "正在下载 mypanel $version ($arch)…"
  curl --proto '=https' --proto-redir '=https' -fLsS --retry 3 --connect-timeout 20 --max-time 300 \
    "https://github.com/cnet999/mypanel/releases/download/v$version/$file" -o "$file"
  printf '%s  %s\n' "$expected" "$file" | sha256sum -c -
  tar -xzf "$file" --no-same-owner
  # curl | bash consumes stdin. Reconnect the installer to the user's terminal.
  if ( : </dev/tty ) 2>/dev/null; then
    "${elevate[@]}" bash navie/install.sh </dev/tty
  else
    "${elevate[@]}" bash navie/install.sh </dev/null
  fi
)

deploy
