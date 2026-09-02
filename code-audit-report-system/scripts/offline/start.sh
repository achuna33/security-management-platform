#!/usr/bin/env bash
# 启动: MySQL -> 应用 -> Nginx
# 后端配置唯一来源: config/application-offline.properties（不使用 .env）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

# shellcheck disable=SC1091
. "$ROOT/bin/load-app-config.sh"

PID_FILE="$ROOT/logs/app.pid"
LOG_FILE="$ROOT/logs/app.log"
JAR="$ROOT/app/vulnerability-management-platform.jar"
APP_CONF="$ROOT/config/application-offline.properties"
APP_ONLY=0
for a in "$@"; do
  case "$a" in
    --app-only) APP_ONLY=1 ;;
  esac
done

err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }
info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }

if [ ! -f "$JAR" ]; then
  err "缺少 $JAR"
  exit 1
fi

if [ ! -f "$APP_CONF" ]; then
  err "缺少 $APP_CONF ，请先执行: ./一键安装.sh"
  exit 1
fi

if ! load_offline_app_config "$ROOT"; then
  err "无法读取 $APP_CONF"
  exit 1
fi

if [ -z "${DB_PASSWORD:-}" ]; then
  err "配置文件中 spring.datasource.password 为空，请重新执行 ./一键安装.sh"
  exit 1
fi

if [ ! -x "$ROOT/bin/verify-runtime.sh" ]; then
  err "缺少离线运行时校验脚本: $ROOT/bin/verify-runtime.sh"
  exit 1
fi
bash "$ROOT/bin/verify-runtime.sh"

# 1) MySQL
if [ -x "$ROOT/bin/mysql.sh" ] && [ -x "$ROOT/runtime/mysql/bin/mysqld" ]; then
  bash "$ROOT/bin/mysql.sh" start
  bash "$ROOT/bin/mysql.sh" wait
fi

# 2) App
if [ -f "$PID_FILE" ]; then
  old="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [ -n "${old:-}" ] && kill -0 "$old" 2>/dev/null; then
    info "应用已在运行 (pid=$old)"
  else
    rm -f "$PID_FILE"
  fi
fi

if [ ! -f "$PID_FILE" ] || ! kill -0 "$(cat "$PID_FILE" 2>/dev/null)" 2>/dev/null; then
  if [ -x "$ROOT/runtime/jdk8/bin/java" ]; then
    export JAVA_HOME="$ROOT/runtime/jdk8"
    export PATH="$JAVA_HOME/bin:$PATH"
  elif [ -z "${JAVA_HOME:-}" ] || [ ! -x "${JAVA_HOME}/bin/java" ]; then
    if ! command -v java >/dev/null 2>&1; then
      err "未找到 Java"
      exit 1
    fi
  fi

  mkdir -p "$ROOT/logs" "$ROOT/data/uploads"

  # 仅通过外部 application-offline.properties 提供数据源，不传 .env / 不覆盖 CLI 密码
  ARGS=(
    -jar "$JAR"
    "--spring.profiles.active=offline"
    "--spring.config.additional-location=optional:file:${ROOT}/config/"
  )
  nohup java "${ARGS[@]}" >>"$LOG_FILE" 2>&1 &
  echo $! >"$PID_FILE"
  info "应用已启动 pid=$(cat "$PID_FILE")"
fi

# 3) Nginx
if [ "$APP_ONLY" != "1" ] && [ -x "$ROOT/bin/nginx.sh" ] && [ -x "$ROOT/runtime/nginx/sbin/nginx" ]; then
  bash "$ROOT/bin/nginx.sh" start
fi

info "访问: http://127.0.0.1:${NGINX_PORT:-8080}/"
