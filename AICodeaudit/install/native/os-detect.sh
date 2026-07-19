# 操作系统与包管理器检测（由 install/native/*.sh source）

# 输出: apt | dnf | yum | brew | pacman | zypper | apk | 空
detect_pkg() {
  OS="$(uname -s)"
  if [ "$OS" = "Darwin" ]; then
    echo "brew"
    return 0
  fi

  if [ -f /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release 2>/dev/null || true
    id="${ID:-}"
    like="${ID_LIKE:-}"

    case "$id" in
      debian|ubuntu|linuxmint|pop|kali|raspbian|deepin|uos)
        echo "apt"
        return 0
        ;;
      rhel|centos|rocky|almalinux|fedora|amzn|alinux|tencentos|openEuler|ol|anolis)
        if command -v dnf >/dev/null 2>&1; then
          echo "dnf"
        else
          echo "yum"
        fi
        return 0
        ;;
      arch|manjaro|endeavouros|garuda)
        echo "pacman"
        return 0
        ;;
      opensuse*|sles|sled)
        echo "zypper"
        return 0
        ;;
      alpine)
        echo "apk"
        return 0
        ;;
    esac

    case "$like" in
      *debian*|*ubuntu*)
        echo "apt"
        return 0
        ;;
      *rhel*|*fedora*|*centos*)
        if command -v dnf >/dev/null 2>&1; then
          echo "dnf"
        else
          echo "yum"
        fi
        return 0
        ;;
      *suse*)
        echo "zypper"
        return 0
        ;;
      *arch*)
        echo "pacman"
        return 0
        ;;
    esac
  fi

  if [ -f /etc/debian_version ]; then
    echo "apt"
    return 0
  fi
  if [ -f /etc/redhat-release ]; then
    if command -v dnf >/dev/null 2>&1; then
      echo "dnf"
    else
      echo "yum"
    fi
    return 0
  fi
  if [ -f /etc/arch-release ]; then
    echo "pacman"
    return 0
  fi
  if [ -f /etc/alpine-release ]; then
    echo "apk"
    return 0
  fi

  echo ""
}

read_os_release_value() {
  _key="$1"
  if [ -f /etc/os-release ]; then
    awk -F= -v key="$_key" '
      $1 == key {
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2)
        gsub(/^"/, "", $2)
        gsub(/"$/, "", $2)
        print $2
        exit
      }
    ' /etc/os-release 2>/dev/null
  fi
}

os_id() {
  read_os_release_value ID
}

os_like() {
  read_os_release_value ID_LIKE
}

os_version_id() {
  read_os_release_value VERSION_ID
}

os_major_version() {
  _ver="${1:-$(os_version_id 2>/dev/null || true)}"
  printf '%s\n' "$_ver" | awk -F. 'NF { print $1; exit }'
}

os_runtime_tag_candidates() {
  _id="$(os_id 2>/dev/null || true)"
  _major="$(os_major_version 2>/dev/null || true)"
  _seen="|"
  for _tag in \
    "${_id}${_major}" \
    "el${_major}" \
    "rhel${_major}" \
    "linux${_major}" \
    "${_id}" \
    "el" \
    "rhel"
  do
    [ -n "$_tag" ] || continue
    case "$_seen" in
      *"|${_tag}|"*) continue ;;
    esac
    _seen="${_seen}${_tag}|"
    printf '%s\n' "$_tag"
  done
}

# Homebrew 可执行文件（sudo 环境下 PATH 可能不含 brew）
resolve_brew() {
  if command -v brew >/dev/null 2>&1; then
    command -v brew
    return 0
  fi
  for candidate in /opt/homebrew/bin/brew /usr/local/bin/brew; do
    if [ -x "$candidate" ]; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

# 以 root 执行；非 root 时尝试 sudo
run_privileged() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
    return $?
  fi
  if command -v sudo >/dev/null 2>&1; then
    sudo "$@"
    return $?
  fi
  return 1
}

# macOS：sudo 下以原用户运行 brew
run_brew() {
  brew_bin="$(resolve_brew)" || return 1
  if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
    sudo -u "$SUDO_USER" -H "$brew_bin" "$@"
  else
    "$brew_bin" "$@"
  fi
}

# 容器/Docker 常见：继承宿主机代理但容器内 127.0.0.1 不可达；IPv6 不可达导致 apk 失败
prepare_container_network() {
  _proxy="${HTTPS_PROXY:-${https_proxy:-${HTTP_PROXY:-${http_proxy:-}}}}"
  if [ -n "$_proxy" ]; then
    _hostport="${_proxy#*://}"
    _host="${_hostport%%:*}"
    _port="${_hostport##*:}"
    case "$_host" in
      127.0.0.1|localhost)
        _drop=0
        if command -v nc >/dev/null 2>&1; then
          nc -z "$_host" "$_port" 2>/dev/null || _drop=1
        else
          _drop=1
        fi
        if [ "$_drop" -eq 1 ]; then
          unset HTTPS_PROXY https_proxy HTTP_PROXY http_proxy NO_PROXY no_proxy
          printf '\033[1;33m[WARN]\033[0m 已清除不可达的代理: %s\n' "$_proxy" >&2
        fi
        ;;
    esac
  fi
  if [ -w /proc/sys/net/ipv6/conf/all/disable_ipv6 ] 2>/dev/null; then
    if [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null)" = "0" ]; then
      if command -v nc >/dev/null 2>&1 && ! nc -z -w2 2a04:4e42:5c::644 443 2>/dev/null; then
        echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || true
      fi
    fi
  fi
}
