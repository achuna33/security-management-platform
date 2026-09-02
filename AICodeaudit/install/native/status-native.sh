#!/bin/sh
# 裸机服务状态
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$INSTALL_DIR/lib/services.sh"

PID_DIR="$INSTALL_DIR/.pids"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }

check_pid() {
  _name="$1"
  _pf="$PID_DIR/${_name}.pid"
  if [ -f "$_pf" ] && kill -0 "$(cat "$_pf")" 2>/dev/null; then
    printf '  [OK] %s running (pid %s)\n' "$_name" "$(cat "$_pf")"
  else
    printf '  [--] %s not running\n' "$_name"
  fi
}

info "── 进程 ──"
check_pid backend
check_pid dify-api
check_pid dify-worker
check_pid dify-worker-beat
check_pid dify-plugin-daemon
check_pid dify-sandbox
check_pid dify-web

info ""
info "── 端口 ──"
for spec in "3306:MySQL" "7687:Neo4j" "5432:PostgreSQL" "6379:Redis" "3128:Squid SSRF" "8080:Weaviate" "8194:Dify Sandbox" "5001:Dify API" "5002:Dify plugin-daemon" "3000:Dify Web" "8082:Backend" "8081:Frontend/nginx"; do
  port="${spec%%:*}"
  label="${spec#*:}"
  if port_open "$port"; then
    printf '  [OK] %s %s\n' "$label" "$port"
  else
    printf '  [--] %s %s\n' "$label" "$port"
  fi
done
