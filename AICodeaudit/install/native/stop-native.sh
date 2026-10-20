#!/bin/sh
# 停止 AICodeaudit 裸机进程
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
PID_DIR="$INSTALL_DIR/.pids"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }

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

stop_pidfile backend

if command -v systemctl >/dev/null 2>&1; then
  systemctl stop nginx 2>/dev/null || true
  systemctl stop weaviate 2>/dev/null || true
fi

info "裸机服务已停止（数据库/Neo4j 仍运行，需单独 systemctl stop）"
