#!/usr/bin/env bash
# 漏洞管理平台 — 一键离线安装并启动
# 中间件: 包内 MySQL + JDK8 + Nginx；应用 JAR + 前端静态资源
#
# 后端唯一配置文件: config/application-offline.properties
# （随机生成 MySQL 密码并写入该文件，不使用 .env）
#
# 用法:
#   ./一键安装.sh
#   ./一键安装.sh --yes
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }
ok()   { printf '\033[1;32m[ OK ]\033[0m %s\n' "$*"; }

YES=0
for a in "$@"; do
  case "$a" in
    -y|--yes|--non-interactive) YES=1 ;;
  esac
done

prompt() {
  local var="$1" tip="$2" def="${3:-}"
  local val
  if [ "$YES" = "1" ]; then
    printf -v "$var" '%s' "$def"
    return
  fi
  if [ -n "$def" ]; then
    read -r -p "$tip [$def]: " val || true
    val="${val:-$def}"
  else
    read -r -p "$tip: " val || true
  fi
  printf -v "$var" '%s' "$val"
}

rand_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24
  else
    head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

# MySQL 友好随机密码：字母数字，避免 shell/properties 特殊字符
rand_mysql_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 24 | tr -d '/+=' | head -c 24
  else
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 24
  fi
}

wait_http() {
  local url="$1" name="$2" max="${3:-90}"
  local i
  for i in $(seq 1 "$max"); do
    if command -v curl >/dev/null 2>&1; then
      if curl -sf -o /dev/null --max-time 2 "$url"; then
        ok "$name 就绪: $url"
        return 0
      fi
    fi
    sleep 1
  done
  warn "$name 等待超时: $url（可稍后查看日志）"
  return 1
}

validate_port() {
  local value="$1" name="$2"
  if ! [[ "$value" =~ ^[0-9]+$ ]] || [ "$value" -lt 1 ] || [ "$value" -gt 65535 ]; then
    err "${name}必须是 1-65535 的整数，当前: $value"
    exit 1
  fi
}

database_name_from_url() {
  local url="$1" path
  case "$url" in
    jdbc:mysql://*/*)
      path="${url#jdbc:mysql://}"
      path="${path#*/}"
      printf '%s' "${path%%\?*}"
      ;;
  esac
}

# --- 前置检查 ---
missing=0
for f in \
  "$ROOT/app/vulnerability-management-platform.jar" \
  "$ROOT/web/index.html" \
  "$ROOT/runtime/mysql/bin/mysqld" \
  "$ROOT/runtime/nginx/sbin/nginx" \
  "$ROOT/bin/mysql.sh" \
  "$ROOT/bin/nginx.sh" \
  "$ROOT/bin/load-app-config.sh"
 do
  if [ ! -e "$f" ]; then
    err "缺少: $f"
    missing=1
  fi
done
if [ ! -x "$ROOT/runtime/jdk8/bin/java" ] && ! command -v java >/dev/null 2>&1; then
  err "缺少 runtime/jdk8，且系统无 java"
  missing=1
fi
[ "$missing" = "0" ] || exit 1

if [ ! -x "$ROOT/bin/verify-runtime.sh" ]; then
  err "缺少离线运行时校验脚本: $ROOT/bin/verify-runtime.sh"
  exit 1
fi
bash "$ROOT/bin/verify-runtime.sh"

info "=========================================="
info " 漏洞管理平台 — 完全离线一键安装"
info " 中间件: MySQL + JDK + Nginx + 应用"
info "=========================================="
echo

APP_CONF="$ROOT/config/application-offline.properties"
CREDENTIALS_FILE="$ROOT/config/install-credentials.txt"
EXISTING_CONFIG=0
MYSQL_ROOT_PASSWORD=""
JWT_SECRET=""

if [ -f "$APP_CONF" ]; then
  # shellcheck disable=SC1091
  . "$ROOT/bin/load-app-config.sh"
  if ! load_offline_app_config "$ROOT"; then
    err "已有配置无法读取: $APP_CONF"
    exit 1
  fi
  if [ -z "${DB_PASSWORD:-}" ]; then
    err "已有配置缺少 spring.datasource.password，无法确认 MySQL 密码: $APP_CONF"
    exit 1
  fi
  MYSQL_ROOT_PASSWORD="$DB_PASSWORD"
  JWT_SECRET="$(prop_get "$APP_CONF" "jwt.secret" || true)"
  DB_NAME="$(database_name_from_url "${DB_URL:-}")"
  EXISTING_CONFIG=1
  info "检测到已有配置，将复用 MySQL 密码与 JWT，避免重复安装时凭据漂移"
fi

prompt NGINX_PORT "对外访问端口 (Nginx)" "${NGINX_PORT:-8080}"
prompt SERVER_PORT "后端端口 (仅本机)" "${SERVER_PORT:-8881}"
prompt MYSQL_PORT "包内 MySQL 端口" "${MYSQL_PORT:-13306}"
prompt DB_NAME "数据库名" "${DB_NAME:-audit-report-system}"

validate_port "$NGINX_PORT" "Nginx 端口"
validate_port "$SERVER_PORT" "后端端口"
validate_port "$MYSQL_PORT" "MySQL 端口"
if ! [[ "$DB_NAME" =~ ^[A-Za-z0-9_-]+$ ]]; then
  err "数据库名只允许字母、数字、下划线和连字符，当前: $DB_NAME"
  exit 1
fi

if [ "$EXISTING_CONFIG" != "1" ]; then
  if [ -d "$ROOT/data/mysql/mysql" ]; then
    err "检测到已初始化的 MySQL 数据目录，但不存在可用的 $APP_CONF"
    err "无法安全推断旧 root 密码。请恢复原配置，或先备份后清空 data/mysql 再安装。"
    exit 1
  fi
  MYSQL_ROOT_PASSWORD="$(rand_mysql_password)"
  JWT_SECRET="$(rand_secret)"
  info "首次安装：已随机生成 MySQL root 密码与 JWT"
elif [ -z "$JWT_SECRET" ]; then
  JWT_SECRET="$(rand_secret)"
  warn "已有配置缺少 jwt.secret，已补充生成新值"
fi

if [ "$NGINX_PORT" = "80" ] || [ "$NGINX_PORT" = "443" ]; then
  if [ "$(id -u)" -ne 0 ]; then
    warn "端口 ${NGINX_PORT} 通常需要 root。若启动失败请改用 8080 或 sudo 运行。"
  fi
fi

export MYSQL_PORT MYSQL_ROOT_PASSWORD
export NGINX_PORT BACKEND_PORT="$SERVER_PORT" BACKEND_HOST="127.0.0.1"
export WEB_ROOT="$ROOT/web"

mkdir -p "$ROOT/config" "$ROOT/data/uploads" "$ROOT/data/mysql" "$ROOT/logs" "$ROOT/bin"

# --- 1) MySQL ---
info "[1/5] 初始化并启动 MySQL ..."
bash "$ROOT/bin/mysql.sh" start
bash "$ROOT/bin/mysql.sh" wait

create_database_sql="CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
if [ "$EXISTING_CONFIG" = "1" ]; then
  if ! bash "$ROOT/bin/mysql.sh" sql "$create_database_sql"; then
    err "使用已有配置中的密码连接 MySQL 失败，安装已停止"
    err "请核对 $APP_CONF 中的 spring.datasource.password"
    exit 1
  fi
else
  set_password_sql="ALTER USER 'root'@'localhost' IDENTIFIED WITH mysql_native_password BY '${MYSQL_ROOT_PASSWORD}'; ${create_database_sql} FLUSH PRIVILEGES;"
  if ! MYSQL_ROOT_PASSWORD= bash "$ROOT/bin/mysql.sh" sql "$set_password_sql"; then
    err "首次设置 MySQL root 密码或创建数据库失败，安装已停止"
    exit 1
  fi
fi
ok "MySQL 账号与库已就绪"

DB_URL="jdbc:mysql://127.0.0.1:${MYSQL_PORT}/${DB_NAME}?useSSL=false&serverTimezone=UTC&allowPublicKeyRetrieval=true&characterEncoding=utf8"

# --- 2) 写后端唯一配置文件 ---
info "[2/5] 写入 config/application-offline.properties ..."
APP_CONF_TMP="${APP_CONF}.tmp.$$"
cat > "$APP_CONF_TMP" <<EOF
# Generated by 一键安装.sh — backend runtime config (do not commit)
# Credentials are generated once and reused during repeated installation.

server.port=${SERVER_PORT}
server.address=127.0.0.1

spring.datasource.url=${DB_URL}
spring.datasource.username=root
spring.datasource.password=${MYSQL_ROOT_PASSWORD}

jwt.secret=${JWT_SECRET}

upload.folder=${ROOT}/data/uploads
app.frontend.dir=${ROOT}/web
# Allow any Origin (port-mapped Docker/host access must not be locked to NGINX_PORT).
app.cors.allowed-origins=*

# Used by start/stop shell scripts (ignored by Spring if unbound)
app.mysql.port=${MYSQL_PORT}
app.nginx.port=${NGINX_PORT}
EOF
mv "$APP_CONF_TMP" "$APP_CONF"
chmod 600 "$APP_CONF"
ok "已写入 $APP_CONF"

cat > "$CREDENTIALS_FILE" <<EOF
# 漏洞管理平台安装凭据，请妥善保管
database.host=127.0.0.1
database.port=${MYSQL_PORT}
database.name=${DB_NAME}
database.username=root
database.password=${MYSQL_ROOT_PASSWORD}
admin.username=admin
admin.initial-password=123456
EOF
chmod 600 "$CREDENTIALS_FILE"
ok "安装凭据已写入 $CREDENTIALS_FILE"

# --- 3) 应用 ---
info "[3/5] 启动应用后端 ..."
bash "$ROOT/start.sh" --app-only
if ! wait_http "http://127.0.0.1:${SERVER_PORT}/" "后端" 90; then
  err "后端启动失败，日志末尾:"
  tail -n 80 "$ROOT/logs/app.log" 2>/dev/null || true
  exit 1
fi

# --- 4) Nginx ---
info "[4/5] 配置并启动 Nginx ..."
bash "$ROOT/bin/nginx.sh" start
if ! wait_http "http://127.0.0.1:${NGINX_PORT}/healthz" "Nginx" 30; then
  err "Nginx 健康检查失败"
  tail -n 80 "$ROOT/runtime/nginx/logs/error.log" 2>/dev/null || true
  exit 1
fi
if ! wait_http "http://127.0.0.1:${NGINX_PORT}/" "站点" 30; then
  err "前端站点不可访问"
  tail -n 80 "$ROOT/runtime/nginx/logs/error.log" 2>/dev/null || true
  exit 1
fi

app_pid="$(cat "$ROOT/logs/app.pid" 2>/dev/null || true)"
if [ -z "$app_pid" ] || ! kill -0 "$app_pid" 2>/dev/null; then
  err "后端进程未运行，安装失败"
  tail -n 80 "$ROOT/logs/app.log" 2>/dev/null || true
  exit 1
fi

# --- 5) 状态 ---
info "[5/5] 汇总状态 ..."
bash "$ROOT/bin/mysql.sh" status || true
bash "$ROOT/bin/nginx.sh" status || true
bash "$ROOT/status.sh" || true

echo
ok "全部中间件已安装并启动"
info "请访问: http://127.0.0.1:${NGINX_PORT}/"
info "默认管理员: admin / 123456（请尽快修改）"
info "后端配置: config/application-offline.properties"
info "安装凭据: config/install-credentials.txt"
info "管理: ./start.sh  ./stop.sh  ./status.sh"
info "日志: logs/app.log  logs/mysql.log  runtime/nginx/logs/"
