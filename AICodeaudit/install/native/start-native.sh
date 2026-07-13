#!/bin/sh
# 启动 AICodeaudit 裸机全栈
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$INSTALL_DIR/paths.sh"
. "$INSTALL_DIR/os-detect.sh"
. "$INSTALL_DIR/lib/services.sh"

detect_install_layout

APP_PORT="${APP_PORT:-8081}"
BACKEND_PORT="${BACKEND_PORT:-8082}"
PID_DIR="$INSTALL_DIR/.pids"
LOG_DIR="$INSTALL_DIR/.logs"
LOCAL_CFG="$(config_local_file)"
NGINX_CONF="/etc/nginx/conf.d/aicodeaudit.conf"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

mkdir -p "$PID_DIR" "$LOG_DIR"

start_systemd_db() {
  if systemctl_available; then
    run_privileged systemctl start mysqld mariadb mysql neo4j 2>/dev/null || true
  fi
}

configure_nginx() {
  if ! command -v nginx >/dev/null 2>&1; then
    warn "未安装 nginx"
    return 1
  fi
  tpl="$INSTALL_DIR/templates/nginx-aicodeaudit.conf"
  if [ -f "$tpl" ]; then
    sed "s|ROOT_DIR_PLACEHOLDER|$ROOT_DIR|g" "$tpl" | run_privileged tee "$NGINX_CONF" >/dev/null
  fi
  run_privileged nginx -t 2>/dev/null && run_privileged systemctl reload nginx 2>/dev/null \
    || run_privileged nginx -s reload 2>/dev/null \
    || run_privileged systemctl start nginx 2>/dev/null \
    || true
}

start_backend() {
  jar="$JAR_PATH"
  if [ "$RELEASE_LAYOUT" -eq 0 ]; then
    jar="$ROOT_DIR/backend/target/code-audit-backend.jar"
    [ -f "$jar" ] || jar=""
  fi
  if [ -z "$jar" ] || [ ! -f "$jar" ]; then
    err "未找到后端 JAR"
    return 1
  fi
  if [ -f "$PID_DIR/backend.pid" ] && kill -0 "$(cat "$PID_DIR/backend.pid")" 2>/dev/null; then
    info "后端已在运行"
    return 0
  fi
  java_bin="$(resolve_java8_bin 2>/dev/null || true)"
  if [ -z "$java_bin" ]; then
    if command -v java >/dev/null 2>&1; then
      java_bin="$(command -v java)"
    else
      err "未找到 Java 8（后端）"
      return 1
    fi
  fi
  backend_dir="$ROOT_DIR/backend"
  backend_logs_dir="$backend_dir/logs"
  mkdir -p "$backend_logs_dir"
  export AICODEAUDIT_LOG_DIR="$backend_logs_dir"
  (
    cd "$backend_dir"
    nohup "$java_bin" -jar "$jar" \
      --server.port="$BACKEND_PORT" \
      -Dapp.logs.directory="$backend_logs_dir" \
      -Dlogging.file.path="$backend_logs_dir" \
      --spring.config.additional-location="optional:file:${CONFIG_DIR}/" \
      >>"$LOG_DIR/backend.log" 2>&1 &
    echo $! >"$PID_DIR/backend.pid"
  )
  info "后端已启动 pid $(cat "$PID_DIR/backend.pid")"
  wait_http "http://127.0.0.1:${BACKEND_PORT}/api/license/status" 90 \
    && info "后端 API 就绪" || warn "后端 API 未就绪，见 $LOG_DIR/backend.log"
}

start_systemd_db

if [ -f "$INSTALL_DIR/.install-ai-enabled" ]; then
  sh "$INSTALL_DIR/start-dify.sh" || warn "Dify 启动未完成"
fi

configure_nginx || true

if [ -f "$(config_local_file)" ]; then
  . "$INSTALL_DIR/lib/sync-credentials.sh"
  sync_backend_credentials && info "已同步数据库凭据到后端配置" || true
fi

start_backend || exit 1

info "AICodeaudit: http://127.0.0.1:${APP_PORT}/"
info "后端 API: http://127.0.0.1:${BACKEND_PORT}/api/"
