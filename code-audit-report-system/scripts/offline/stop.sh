#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_FILE="$ROOT/logs/app.pid"

# shellcheck disable=SC1091
. "$ROOT/bin/load-app-config.sh" 2>/dev/null || true
load_offline_app_config "$ROOT" 2>/dev/null || true

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }

# 1) Nginx
if [ -x "$ROOT/bin/nginx.sh" ]; then
  bash "$ROOT/bin/nginx.sh" stop || true
fi

# 2) App
if [ -f "$PID_FILE" ]; then
  pid="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      kill -0 "$pid" 2>/dev/null || break
      sleep 1
    done
    kill -9 "$pid" 2>/dev/null || true
    info "应用已停止 pid=$pid"
  else
    warn "应用进程不存在"
  fi
  rm -f "$PID_FILE"
else
  pkill -f "vulnerability-management-platform.jar" 2>/dev/null || true
fi

# 3) MySQL
if [ -x "$ROOT/bin/mysql.sh" ]; then
  bash "$ROOT/bin/mysql.sh" stop || true
fi
