#!/usr/bin/env bash
# n-ui 1.13.0 — download the matching native release, then run its installer.
set -euo pipefail

deploy() (
  local version=1.13.0 arch expected file dir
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
    amd64) expected=39e8052b250e8a06770f5796c75a800db762cd190ad8410e5d4f1ecf82129d4f ;;
    arm64) expected=0e720555aaf1778e3a2e62d670285482352d34ca1f0715c0fee3ae0772f14e96 ;;
    *) echo "暂不支持 $arch" >&2; exit 1 ;;
  esac
  if (( EUID != 0 )); then
    command -v sudo >/dev/null || { echo '请使用 root 或安装 sudo。' >&2; exit 1; }
    local -a proxy_vars=()
    local var joined
    for var in http_proxy https_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY; do
      if [[ -n ${!var:-} ]]; then
        proxy_vars+=("$var")
      fi
    done
    if (( ${#proxy_vars[@]} > 0 )); then
      joined=$(IFS=,; printf '%s' "${proxy_vars[*]}")
      elevate=(sudo "--preserve-env=$joined")
    else
      elevate=(sudo)
    fi
  fi
  file="navie-linux-$arch.tar.gz"
  dir=$(mktemp -d)
  trap 'rm -rf -- "$dir"' EXIT
  cd "$dir"
  echo "正在下载 n-ui $version ($arch)…"
  curl --proto '=https' --proto-redir '=https' -fLsS --retry 3 --connect-timeout 20 --max-time 300 \
    "https://github.com/cnet999/n-ui/releases/download/v$version/$file" -o "$file"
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
