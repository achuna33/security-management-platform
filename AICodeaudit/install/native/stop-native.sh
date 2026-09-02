#!/bin/sh
# 停止 AICodeaudit 裸机进程
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$INSTALL_DIR/paths.sh"
detect_install_layout
PID_DIR="$INSTALL_DIR/.pids"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }

unmount_sandbox_rootfs() {
  _rootfs="$1"
  [ -n "$_rootfs" ] && [ -d "$_rootfs" ] || return 0
  if [ -r /proc/self/mounts ]; then
    awk -v p="$_rootfs" '$2 == p || index($2,p "/")==1 {print $2}' /proc/self/mounts \
      | sort -r \
      | while IFS= read -r _mnt; do
          [ -n "$_mnt" ] || continue
          umount -R "$_mnt" 2>/dev/null || umount -l "$_mnt" 2>/dev/null || true
        done
  fi
  umount -R "$_rootfs/dev" 2>/dev/null || umount -l "$_rootfs/dev" 2>/dev/null || true
  umount "$_rootfs/proc" 2>/dev/null || umount -l "$_rootfs/proc" 2>/dev/null || true
  umount -R "$_rootfs" 2>/dev/null || umount -l "$_rootfs" 2>/dev/null || true
}

stop_pidfile() {
  _name="$1"
  _pf="$PID_DIR/${_name}.pid"
  if [ -f "$_pf" ]; then
    _pid="$(cat "$_pf")"
    if kill -0 "$_pid" 2>/dev/null; then
      kill -TERM "-$_pid" 2>/dev/null || kill "$_pid" 2>/dev/null || true
      info "已停止 $_name (pid $_pid)"
    fi
    rm -f "$_pf"
  fi
}

for name in dify-web dify-plugin-daemon dify-worker-beat dify-worker dify-api dify-sandbox backend; do
  stop_pidfile "$name"
done

DIFY_DIR="$ROOT_DIR/dify"
if [ -f "$INSTALL_DIR/.dify-install.env" ]; then
  . "$INSTALL_DIR/.dify-install.env"
  case "${DIFY_INSTALL_DIR:-dify}" in
    /*) DIFY_DIR="$DIFY_INSTALL_DIR" ;;
    *) DIFY_DIR="$ROOT_DIR/${DIFY_INSTALL_DIR:-dify}" ;;
  esac
fi
for pattern in \
  "$DIFY_DIR/plugin-daemon/bin/dify-plugin-daemon" \
  "$DIFY_DIR/sandbox/dify-sandbox" \
  "$DIFY_DIR/api/.venv/bin/python -m gunicorn" \
  "$DIFY_DIR/api/.venv/bin/python -m flask" \
  "$DIFY_DIR/api/.venv/bin/python -m celery"; do
  pkill -TERM -f "$pattern" 2>/dev/null || true
done
pkill -TERM -x dify-sandbox 2>/dev/null || true
unmount_sandbox_rootfs "$DIFY_DIR/sandbox/rootfs"

if command -v systemctl >/dev/null 2>&1; then
  systemctl stop nginx 2>/dev/null || true
  systemctl stop squid weaviate 2>/dev/null || true
fi

info "裸机服务已停止（数据库/Neo4j 仍运行，需单独 systemctl stop）"
