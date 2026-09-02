#!/bin/sh
# 完全离线安装护栏：允许本地健康检查和本地包，拒绝目标机远程下载。

offline_guard_real_command() {
  _name="$1"
  _path="$(command -v "$_name" 2>/dev/null || true)"
  case "$_path" in
    "${AICODEAUDIT_OFFLINE_GUARD_DIR:-}"/*) _path="" ;;
  esac
  printf '%s\n' "$_path"
}

enable_offline_network_guard() {
  aicodeaudit_offline_install 2>/dev/null || return 0
  [ "${AICODEAUDIT_OFFLINE_GUARD:-0}" = "1" ] && return 0

  AICODEAUDIT_OFFLINE_GUARD_DIR="${INSTALL_DIR}/.offline-bin"
  export AICODEAUDIT_OFFLINE_GUARD_DIR
  mkdir -p "$AICODEAUDIT_OFFLINE_GUARD_DIR"

  for _tool in curl wget git pip pip3 npm npx pnpm corepack uv dnf yum rpm apt apt-get; do
    _upper="$(printf '%s' "$_tool" | tr '[:lower:]-' '[:upper:]_')"
    _real="$(offline_guard_real_command "$_tool")"
    eval "AICODEAUDIT_REAL_${_upper}=\$_real"
    eval "export AICODEAUDIT_REAL_${_upper}"
  done

  cat >"$AICODEAUDIT_OFFLINE_GUARD_DIR/aicodeaudit-offline-command" <<'EOF'
#!/bin/sh
set -eu

name="$(basename "$0")"
upper="$(printf '%s' "$name" | tr '[:lower:]-' '[:upper:]_')"
eval "real=\${AICODEAUDIT_REAL_${upper}:-}"

deny() {
  printf '\033[1;31m[ERR ]\033[0m 完全离线护栏阻止联网命令: %s %s\n' "$name" "$*" >&2
  exit 97
}

is_local_url() {
  case "$1" in
    http://127.0.0.1:*|http://127.0.0.1/*|http://localhost:*|http://localhost/*|http://[::1]:*|http://[::1]/*)
      return 0
      ;;
    http://100.100.100.200/latest/meta-data/*|http://169.254.169.254/latest/meta-data/*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

case "$name" in
  curl|wget)
    for arg in "$@"; do
      case "$arg" in
        http://*|https://*)
          is_local_url "$arg" || deny "$@"
          ;;
      esac
    done
    ;;
  git)
    case "${1:-}" in
      clone|fetch|pull|push|ls-remote) deny "$@" ;;
    esac
    ;;
  pip|pip3)
    case " $* " in
      *" install "*)
        case " $* " in
          *" --no-index "*) ;;
          *) deny "$@" ;;
        esac
        ;;
    esac
    ;;
  npm|npx)
    case "${1:-}" in
      install|i|add|update|upgrade|exec|dlx) deny "$@" ;;
    esac
    ;;
  pnpm)
    case "${1:-}" in
      install|i|add|update|upgrade|fetch|dlx|exec) deny "$@" ;;
    esac
    ;;
  corepack)
    case "${1:-}" in
      prepare|install|use|up) deny "$@" ;;
    esac
    ;;
  uv)
    case " $* " in
      *" sync "*|*" pip install "*)
        case " $* " in
          *" --offline "*) ;;
          *) deny "$@" ;;
        esac
        ;;
    esac
    ;;
  dnf|yum)
    for arg in "$@"; do
      case "$arg" in http://*|https://*) deny "$@" ;; esac
    done
    case "${1:-}" in
      remove|erase|clean) ;;
      *)
        case " $* " in
          *" --disablerepo=* "*) ;;
          *) deny "$@" ;;
        esac
        ;;
    esac
    ;;
  rpm)
    for arg in "$@"; do
      case "$arg" in http://*|https://*) deny "$@" ;; esac
    done
    ;;
  apt|apt-get)
    case "${1:-}" in
      remove|purge|autoremove) ;;
      *) deny "$@" ;;
    esac
    ;;
esac

[ -n "$real" ] || {
  printf '\033[1;31m[ERR ]\033[0m 命令不存在: %s\n' "$name" >&2
  exit 127
}

exec "$real" "$@"
EOF
  chmod +x "$AICODEAUDIT_OFFLINE_GUARD_DIR/aicodeaudit-offline-command"
  # 仅对宿主机真实存在的命令建桩；否则会遮蔽缺失的 dnf（CentOS 7 只有 yum），
  # 导致 command -v dnf 误判并报「命令不存在: dnf」。
  for _tool in curl wget git pip pip3 npm npx pnpm corepack uv dnf yum rpm apt apt-get; do
    _upper="$(printf '%s' "$_tool" | tr '[:lower:]-' '[:upper:]_')"
    eval "_real=\${AICODEAUDIT_REAL_${_upper}:-}"
    [ -n "$_real" ] || continue
    ln -sfn aicodeaudit-offline-command "$AICODEAUDIT_OFFLINE_GUARD_DIR/$_tool"
  done

  PATH="$AICODEAUDIT_OFFLINE_GUARD_DIR:$PATH"
  AICODEAUDIT_OFFLINE_GUARD=1
  PIP_NO_INDEX=1
  UV_OFFLINE=1
  npm_config_offline=true
  COREPACK_ENABLE_NETWORK=0
  export PATH AICODEAUDIT_OFFLINE_GUARD PIP_NO_INDEX UV_OFFLINE npm_config_offline COREPACK_ENABLE_NETWORK
  hash -r 2>/dev/null || true
}
