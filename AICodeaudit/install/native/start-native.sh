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
PUBLIC_FRONTEND_DIR="${PUBLIC_FRONTEND_DIR:-/var/www/aicodeaudit/frontend}"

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
  if [ -d "$FRONTEND_DIR" ]; then
    run_privileged rm -rf "$PUBLIC_FRONTEND_DIR" 2>/dev/null || true
    run_privileged mkdir -p "$PUBLIC_FRONTEND_DIR"
    run_privileged cp -R "$FRONTEND_DIR"/. "$PUBLIC_FRONTEND_DIR"/
    run_privileged find "$PUBLIC_FRONTEND_DIR" -name '._*' -type f -delete 2>/dev/null || true
    run_privileged chown -R root:root "$(dirname "$PUBLIC_FRONTEND_DIR")" 2>/dev/null || true
    run_privileged find "$(dirname "$PUBLIC_FRONTEND_DIR")" -type d -exec chmod 755 {} \; 2>/dev/null || true
    run_privileged find "$(dirname "$PUBLIC_FRONTEND_DIR")" -type f -exec chmod 644 {} \; 2>/dev/null || true
    info "前端静态文件已发布到: $PUBLIC_FRONTEND_DIR"
  else
    err "前端目录不存在: $FRONTEND_DIR"
    return 1
  fi
  tpl="$INSTALL_DIR/templates/nginx-aicodeaudit.conf"
  if [ -f "$tpl" ]; then
    sed \
      -e "s|ROOT_DIR_PLACEHOLDER|$ROOT_DIR|g" \
      -e "s|PUBLIC_FRONTEND_DIR_PLACEHOLDER|$PUBLIC_FRONTEND_DIR|g" \
      "$tpl" | run_privileged tee "$NGINX_CONF" >/dev/null
  fi
  ensure_nginx_systemd_env
  run_nginx_safe -t || {
    err "nginx 配置校验失败: $NGINX_CONF"
    err "若日志包含 OPENSSL_1_1_1 not found，请检查目标机 /usr/local/lib64/libssl.so.1.1 是否污染 nginx 动态库搜索路径"
    return 1
  }
  if systemctl_available; then
    run_privileged systemctl enable nginx 2>/dev/null || true
    run_privileged systemctl restart nginx || {
      err "nginx systemd 服务启动失败"
      return 1
    }
  else
    run_nginx_safe -s reload 2>/dev/null || run_nginx_safe || {
      err "nginx 启动失败"
      return 1
    }
  fi
  wait_port "$APP_PORT" "AICodeaudit 前端/nginx" 30 || {
    err "nginx 启动后未监听 ${APP_PORT}"
    return 1
  }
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
    if port_open "$BACKEND_PORT"; then
      info "后端已在运行，重启以加载最新本地配置"
      kill "$(cat "$PID_DIR/backend.pid")" 2>/dev/null || true
      sleep 2
      if kill -0 "$(cat "$PID_DIR/backend.pid")" 2>/dev/null; then
        kill -9 "$(cat "$PID_DIR/backend.pid")" 2>/dev/null || true
      fi
      rm -f "$PID_DIR/backend.pid"
    else
      warn "后端 pid 仍在但 ${BACKEND_PORT} 未监听，重启"
      kill "$(cat "$PID_DIR/backend.pid")" 2>/dev/null || true
      sleep 1
      rm -f "$PID_DIR/backend.pid"
    fi
  fi
  java_bin="$(resolve_java8_bin 2>/dev/null || true)"
  if [ -z "$java_bin" ]; then
    err "未找到 Java 8（后端必须使用 Java 8；Neo4j 的 Java 17/21 不可混用）"
    err "请安装 java-1.8.0-openjdk，或设置 JAVA8_HOME=/path/to/jdk8"
    return 1
  fi
  info "后端 Java: $java_bin ($("$java_bin" -version 2>&1 | head -n1))"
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
      --spring.config.additional-location="optional:file:${CONFIG_DIR}/application-local.properties" \
      >>"$LOG_DIR/backend.log" 2>&1 &
    echo $! >"$PID_DIR/backend.pid"
  )
  info "后端已启动 pid $(cat "$PID_DIR/backend.pid")"
  if wait_http "http://127.0.0.1:${BACKEND_PORT}/api/license/status" 90; then
    info "后端 API 就绪"
    return 0
  fi
  err "后端 API 未就绪，见 $LOG_DIR/backend.log"
  tail -n 30 "$LOG_DIR/backend.log" >&2 2>/dev/null || true
  return 1
}

start_systemd_db

if [ -f "$INSTALL_DIR/.install-ai-enabled" ]; then
  sh "$INSTALL_DIR/start-dify.sh" || {
    err "Dify 启动失败，终止"
    exit 1
  }
fi

configure_nginx || exit 1

if [ -f "$(config_local_file)" ]; then
  . "$INSTALL_DIR/lib/sync-credentials.sh"
  sync_backend_credentials && info "已同步数据库凭据到后端配置" || true
  if ! verify_installed_credentials; then
    err "数据库凭据校验失败，已停止启动后端。请先修正 install/native/.*-install.env 与 config/application-local.properties 中的数据库连接信息。"
    exit 1
  fi
fi

start_backend || exit 1

info "AICodeaudit: http://127.0.0.1:${APP_PORT}/"
info "后端 API: http://127.0.0.1:${BACKEND_PORT}/api/"
