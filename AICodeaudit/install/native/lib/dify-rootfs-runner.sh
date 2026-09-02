#!/bin/sh
# 在 Dify 官方镜像 rootfs 中执行命令（非 Docker）
set -eu

ROOTFS="${1:-}"
ENV_FILE="${2:-}"
WORKDIR="${3:-/}"
shift 3 || true

[ -n "$ROOTFS" ] && [ -d "$ROOTFS" ] || {
  echo "missing rootfs: $ROOTFS" >&2
  exit 1
}
[ "$#" -gt 0 ] || {
  echo "missing command" >&2
  exit 1
}

copy_host_file() {
  _src="$1"
  _dst="$2"
  [ -f "$_src" ] || return 0
  mkdir -p "$(dirname "$_dst")"
  if [ -e "$_dst" ] && [ "$_src" -ef "$_dst" ]; then
    return 0
  fi
  cp -f "$_src" "$_dst" 2>/dev/null || true
}

copy_host_file /etc/resolv.conf "$ROOTFS/etc/resolv.conf"
copy_host_file /etc/hosts "$ROOTFS/etc/hosts"
copy_host_file /etc/nsswitch.conf "$ROOTFS/etc/nsswitch.conf"
copy_host_file /etc/localtime "$ROOTFS/etc/localtime"

mkdir -p "$ROOTFS/proc" "$ROOTFS/dev" "$ROOTFS/dev/pts"
if command -v mountpoint >/dev/null 2>&1 && ! mountpoint -q "$ROOTFS/proc" 2>/dev/null; then
  mount --bind /proc "$ROOTFS/proc" 2>/dev/null || true
fi
if command -v mountpoint >/dev/null 2>&1 && ! mountpoint -q "$ROOTFS/dev" 2>/dev/null; then
  mount --rbind /dev "$ROOTFS/dev" 2>/dev/null || true
  mount --make-rslave "$ROOTFS/dev" 2>/dev/null || true
fi

if [ -f "$ENV_FILE" ]; then
  # shellcheck disable=SC1090
  set -a
  . "$ENV_FILE"
  set +a
fi

# Docker Desktop 常把宿主机 Clash(7891) 注入容器；容器内 127.0.0.1:7891 不可达，
# uv/pip 会表现为 tunnel error / Connection refused。离线模式下也要清掉坏代理。
drop_unreachable_loopback_proxy() {
  _proxy="${HTTPS_PROXY:-${https_proxy:-${HTTP_PROXY:-${http_proxy:-}}}}"
  [ -n "$_proxy" ] || return 0
  _hostport="${_proxy#*://}"
  _host="${_hostport%%:*}"
  _port="${_hostport##*:}"
  case "$_host" in
    127.0.0.1|localhost) ;;
    *) return 0 ;;
  esac
  _ok=0
  if command -v nc >/dev/null 2>&1; then
    nc -z -w1 "$_host" "$_port" 2>/dev/null && _ok=1
  elif [ -e "/dev/tcp/$_host/$_port" ]; then
    # bash 可用时探测
    (echo >/dev/tcp/"$_host"/"$_port") 2>/dev/null && _ok=1
  fi
  if [ "$_ok" -ne 1 ]; then
    unset HTTPS_PROXY https_proxy HTTP_PROXY http_proxy ALL_PROXY all_proxy
    # 保留 NO_PROXY 无害；避免 uv 继续走坏隧道
  fi
}
drop_unreachable_loopback_proxy

# 将宿主绝对路径的插件存储 bind 进 rootfs（plugin-daemon 在 chroot 内按绝对路径读写）
bind_host_path_into_rootfs() {
  _host="$1"
  [ -n "$_host" ] || return 0
  case "$_host" in
    /*) ;;
    *) return 0 ;;
  esac
  mkdir -p "$_host" "$ROOTFS$_host"
  if command -v mountpoint >/dev/null 2>&1; then
    if ! mountpoint -q "$ROOTFS$_host" 2>/dev/null; then
      mount --bind "$_host" "$ROOTFS$_host" 2>/dev/null || true
    fi
  fi
}
bind_host_path_into_rootfs "${PLUGIN_STORAGE_LOCAL_ROOT:-}"
# WORKING_PATH 通常落在 STORAGE 下；若独立配置也挂载
case "${PLUGIN_WORKING_PATH:-}" in
  "${PLUGIN_STORAGE_LOCAL_ROOT:-}"|"${PLUGIN_STORAGE_LOCAL_ROOT:-}"/*) ;;
  /*) bind_host_path_into_rootfs "$PLUGIN_WORKING_PATH" ;;
esac

# 宿主 PATH 会污染 chroot；强制使用 rootfs 内工具链
if [ -x "$ROOTFS/app/api/.venv/bin/python" ] || [ -x "$ROOTFS/app/api/.venv/bin/flask" ]; then
  export PATH="/app/api/.venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  # docker export 丢失镜像 ENV，这里补齐官方 dify-api 运行必需变量
  # 必须在 source .env 之后强制覆盖：部分 .env 会把 FLASK_APP 写成 app（命名空间包）
  export FLASK_APP="app.py"
  export VIRTUAL_ENV="${VIRTUAL_ENV:-/app/api/.venv}"
  export EDITION="${EDITION:-SELF_HOSTED}"
  export DEPLOY_ENV="${DEPLOY_ENV:-PRODUCTION}"
  export PYTHONIOENCODING="${PYTHONIOENCODING:-utf-8}"
  export TIKTOKEN_CACHE_DIR="${TIKTOKEN_CACHE_DIR:-/app/api/.tiktoken_cache}"
  # Redis 客户端默认 RESP3 在部分 Redis 上会 HELLO 失败
  export REDIS_SERIALIZATION_PROTOCOL="${REDIS_SERIALIZATION_PROTOCOL:-2}"
elif [ -x "$ROOTFS/pnpm/pm2" ] || [ -d "$ROOTFS/pnpm" ]; then
  # 官方 dify-web 镜像 PATH 以 /pnpm 开头（pm2 在此）
  export PATH="/pnpm:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  export PNPM_HOME="${PNPM_HOME:-/pnpm}"
  export NODE_ENV="${NODE_ENV:-production}"
  export EDITION="${EDITION:-SELF_HOSTED}"
  export DEPLOY_ENV="${DEPLOY_ENV:-PRODUCTION}"
  export PORT="${PORT:-3000}"
  export NEXT_TELEMETRY_DISABLED="${NEXT_TELEMETRY_DISABLED:-1}"
  export PM2_INSTANCES="${PM2_INSTANCES:-2}"
elif [ -d "$ROOTFS/usr/local/bin" ]; then
  export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
else
  export PATH="/usr/sbin:/usr/bin:/sbin:/bin"
fi
# 避免宿主 PYTHONHOME/PYTHONPATH 干扰；保留 VIRTUAL_ENV（上面已按 rootfs 设置）
unset PYTHONHOME PYTHONPATH 2>/dev/null || true

# 宿主侧 cd 在 chroot 后不可靠（cwd 常落到 /），必须在 jail 内再 cd。
# 否则 FLASK_APP=app.py 会误加载 /app 命名空间包，导致 upgrade-db 等命令丢失。
if [ ! -d "$ROOTFS$WORKDIR" ]; then
  echo "missing workdir in rootfs: $WORKDIR" >&2
  exit 1
fi

# 用 env - 保留当前导出的 PATH/FLASK_APP，再叠加调用方额外变量
exec chroot "$ROOTFS" /bin/sh -c 'cd "$1" || exit 1; shift; exec env "$@"' _ "$WORKDIR" "$@"
