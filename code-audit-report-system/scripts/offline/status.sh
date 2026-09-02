#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_FILE="$ROOT/logs/app.pid"

# shellcheck disable=SC1091
. "$ROOT/bin/load-app-config.sh"
load_offline_app_config "$ROOT" 2>/dev/null || {
  NGINX_PORT="${NGINX_PORT:-8080}"
  SERVER_PORT="${SERVER_PORT:-8881}"
}

printf '=== 漏洞管理平台状态 ===\n'
printf '目录: %s\n' "$ROOT"
printf '配置: %s\n' "$ROOT/config/application-offline.properties"

[ -x "$ROOT/bin/mysql.sh" ] && bash "$ROOT/bin/mysql.sh" status || true
[ -x "$ROOT/bin/nginx.sh" ] && bash "$ROOT/bin/nginx.sh" status || true

if [ -f "$PID_FILE" ]; then
  pid="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
    printf '应用: 运行中 (pid=%s port=%s)\n' "$pid" "${SERVER_PORT:-8881}"
  else
    printf '应用: 未运行\n'
  fi
else
  printf '应用: 未运行\n'
fi

if command -v curl >/dev/null 2>&1; then
  if curl -sf -o /dev/null --max-time 3 "http://127.0.0.1:${NGINX_PORT:-8080}/healthz"; then
    printf '入口 HTTP (Nginx :%s): 可达\n' "${NGINX_PORT:-8080}"
  else
    printf '入口 HTTP (Nginx :%s): 不可达\n' "${NGINX_PORT:-8080}"
  fi
fi

[ -f "$ROOT/MANIFEST.txt" ] && { printf '\n--- MANIFEST ---\n'; cat "$ROOT/MANIFEST.txt"; }
