#!/usr/bin/env bash
# 包内 Nginx 启停（prefix 模式，无需系统安装）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NGINX_HOME="${NGINX_HOME:-$ROOT/runtime/nginx}"
NGINX_BIN="${NGINX_BIN:-$NGINX_HOME/sbin/nginx}"
NGINX_ERROR_LOG="${NGINX_ERROR_LOG:-$NGINX_HOME/logs/error.log}"
NGINX_PORT="${NGINX_PORT:-8080}"
BACKEND_HOST="${BACKEND_HOST:-127.0.0.1}"
BACKEND_PORT="${BACKEND_PORT:-8881}"
WEB_ROOT="${WEB_ROOT:-$ROOT/web}"
RUNTIME_LIB="${RUNTIME_LIB:-$ROOT/runtime/lib}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

export LD_LIBRARY_PATH="$RUNTIME_LIB:${LD_LIBRARY_PATH:-}"
if [ -d "$RUNTIME_LIB/ossl-modules" ]; then
  export OPENSSL_MODULES="${OPENSSL_MODULES:-$RUNTIME_LIB/ossl-modules}"
fi

need_nginx() {
  if [ ! -x "$NGINX_BIN" ]; then
    err "未找到包内 Nginx: $NGINX_BIN"
    exit 1
  fi
}

render_conf() {
  need_nginx
  mkdir -p "$NGINX_HOME/conf/conf.d" "$NGINX_HOME/logs" \
    "$NGINX_HOME/temp/client_body" "$NGINX_HOME/temp/proxy" \
    "$NGINX_HOME/temp/fastcgi" "$NGINX_HOME/temp/uwsgi" "$NGINX_HOME/temp/scgi"

  # 主配置
  if [ -f "$ROOT/config/nginx.conf" ]; then
    cp "$ROOT/config/nginx.conf" "$NGINX_HOME/conf/nginx.conf"
  elif [ -f "$ROOT/config/nginx.conf.template" ]; then
    cp "$ROOT/config/nginx.conf.template" "$NGINX_HOME/conf/nginx.conf"
  fi
  if ! grep -Eq '^[[:space:]]*user[[:space:]]+' "$NGINX_HOME/conf/nginx.conf" 2>/dev/null; then
    nginx_user=""
    if id nginx >/dev/null 2>&1; then
      nginx_user="nginx"
    elif [ "$(id -u)" -eq 0 ]; then
      nginx_user="root"
    fi
    if [ -n "$nginx_user" ]; then
      tmp_conf="$NGINX_HOME/conf/nginx.conf.tmp.$$"
      {
        printf 'user %s;\n' "$nginx_user"
        cat "$NGINX_HOME/conf/nginx.conf"
      } >"$tmp_conf"
      mv "$tmp_conf" "$NGINX_HOME/conf/nginx.conf"
    fi
  fi

  TPL="$ROOT/config/nginx-vuln-ops.conf.template"
  if [ ! -f "$TPL" ]; then
    err "缺少 $TPL"
    exit 1
  fi
  # 兼容 macOS / Linux sed
  sed -e "s|__NGINX_PORT__|${NGINX_PORT}|g" \
      -e "s|__WEB_ROOT__|${WEB_ROOT}|g" \
      -e "s|__BACKEND_HOST__|${BACKEND_HOST}|g" \
      -e "s|__BACKEND_PORT__|${BACKEND_PORT}|g" \
      "$TPL" > "$NGINX_HOME/conf/conf.d/vuln-ops.conf"

  # mime.types 必须在 conf 目录
  if [ ! -f "$NGINX_HOME/conf/mime.types" ] && [ -f "$ROOT/config/mime.types" ]; then
    cp "$ROOT/config/mime.types" "$NGINX_HOME/conf/mime.types"
  fi
}

is_running() {
  if [ -f "$NGINX_HOME/logs/nginx.pid" ]; then
    pid="$(cat "$NGINX_HOME/logs/nginx.pid" 2>/dev/null || true)"
    if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

cmd_start() {
  render_conf
  if is_running; then
    info "Nginx 已在运行 (pid=$(cat "$NGINX_HOME/logs/nginx.pid"))"
    return 0
  fi
  info "校验 Nginx 配置 ..."
  if ! "$NGINX_BIN" -p "$NGINX_HOME/" -e "$NGINX_ERROR_LOG" -c conf/nginx.conf -t; then
    err "Nginx 配置校验失败"
    exit 1
  fi
  info "启动 Nginx (listen=${NGINX_PORT} -> backend ${BACKEND_HOST}:${BACKEND_PORT}) ..."
  "$NGINX_BIN" -p "$NGINX_HOME/" -e "$NGINX_ERROR_LOG" -c conf/nginx.conf
  sleep 1
  if is_running; then
    info "Nginx 已启动 http://127.0.0.1:${NGINX_PORT}/"
  else
    err "Nginx 启动失败，请查看 $NGINX_HOME/logs/error.log"
    tail -n 40 "$NGINX_HOME/logs/error.log" 2>/dev/null || true
    exit 1
  fi
}

cmd_stop() {
  need_nginx
  if ! is_running; then
    warn "Nginx 未运行"
    rm -f "$NGINX_HOME/logs/nginx.pid"
    return 0
  fi
  info "停止 Nginx ..."
  "$NGINX_BIN" -p "$NGINX_HOME/" -e "$NGINX_ERROR_LOG" -c conf/nginx.conf -s stop 2>/dev/null \
    || "$NGINX_BIN" -p "$NGINX_HOME/" -e "$NGINX_ERROR_LOG" -c conf/nginx.conf -s quit 2>/dev/null \
    || true
  pid="$(cat "$NGINX_HOME/logs/nginx.pid" 2>/dev/null || true)"
  if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    sleep 1
    kill -9 "$pid" 2>/dev/null || true
  fi
  rm -f "$NGINX_HOME/logs/nginx.pid"
  info "Nginx 已停止"
}

cmd_reload() {
  render_conf
  if ! is_running; then
    cmd_start
    return
  fi
  "$NGINX_BIN" -p "$NGINX_HOME/" -e "$NGINX_ERROR_LOG" -c conf/nginx.conf -t
  "$NGINX_BIN" -p "$NGINX_HOME/" -e "$NGINX_ERROR_LOG" -c conf/nginx.conf -s reload
  info "Nginx 已重载"
}

cmd_status() {
  if is_running; then
    echo "Nginx: 运行中 (pid=$(cat "$NGINX_HOME/logs/nginx.pid") port=${NGINX_PORT})"
  else
    echo "Nginx: 未运行"
  fi
}

case "${1:-}" in
  start)  cmd_start ;;
  stop)   cmd_stop ;;
  reload) cmd_reload ;;
  status) cmd_status ;;
  conf)   render_conf; info "配置已生成: $NGINX_HOME/conf/conf.d/vuln-ops.conf" ;;
  *)
    echo "用法: $(basename "$0") {start|stop|reload|status|conf}"
    exit 1
    ;;
esac
