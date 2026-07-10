#!/usr/bin/env sh
# 对齐 AICodeaudit 与漏洞运营（code-audit-report-system）的集成密钥与数据库配置。
# 用法: ./scripts/sync-integration-env.sh
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AI_DIR="${ROOT}/AICodeaudit"
VO_DIR="${ROOT}/code-audit-report-system"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }

random_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 48 | tr -d '\n/'
  else
    date +%s | shasum -a 256 2>/dev/null | awk '{print $1}'
  fi
}

read_env() {
  file="$1"
  key="$2"
  if [ ! -f "$file" ]; then
    return 1
  fi
  grep "^${key}=" "$file" 2>/dev/null | head -n1 | cut -d= -f2- || true
}

upsert_env() {
  file="$1"
  key="$2"
  value="$3"
  if [ ! -f "$file" ]; then
    if [ -f "${file}.example" ]; then
      cp "${file}.example" "$file"
      info "创建 ${file}"
    else
      touch "$file"
    fi
  fi
  tmp="${file}.tmp.$$"
  if grep -q "^${key}=" "$file" 2>/dev/null; then
    awk -v k="$key" -v v="$value" 'BEGIN{done=0} $0 ~ "^" k "=" {print k "=" v; done=1; next} {print} END{if(!done) print k "=" v}' "$file" > "$tmp"
  else
    cp "$file" "$tmp" 2>/dev/null || true
    printf '%s=%s\n' "$key" "$value" >> "$tmp"
  fi
  mv "$tmp" "$file"
}

ensure_ai_env() {
  if [ ! -f "${AI_DIR}/.env" ]; then
    cp "${AI_DIR}/.env.example" "${AI_DIR}/.env"
    info "已从 .env.example 创建 AICodeaudit/.env"
  fi
}

main() {
  if [ ! -d "$AI_DIR" ] || [ ! -d "$VO_DIR" ]; then
    warn "请在本仓库根目录执行（需包含 AICodeaudit 与 code-audit-report-system）"
    exit 1
  fi

  ensure_ai_env

  jwt="$(read_env "${AI_DIR}/.env" JWT_SECRET || true)"
  if [ -z "$jwt" ] || [ "$jwt" = "change_me_to_a_long_random_secret" ]; then
    jwt="local-development-only-jwt-secret-min-32-chars"
    upsert_env "${AI_DIR}/.env" JWT_SECRET "$jwt"
    info "AICodeaudit 使用本地默认 JWT_SECRET（与 application-local.properties 一致）"
  fi

  token="$(read_env "${AI_DIR}/.env" INTEGRATION_SYNC_TOKEN || true)"
  if [ -z "$token" ] || [ "$token" = "change_me_integration_sync_token" ]; then
    token="$(random_secret)"
    upsert_env "${AI_DIR}/.env" INTEGRATION_SYNC_TOKEN "$token"
    info "已生成 INTEGRATION_SYNC_TOKEN"
  fi

  mysql_pw="$(read_env "${AI_DIR}/.env" MYSQL_ROOT_PASSWORD || true)"
  if [ -z "$mysql_pw" ]; then
    mysql_pw="$(read_env "${VO_DIR}/.env" DB_PASSWORD || true)"
  fi

  upsert_env "${VO_DIR}/.env" JWT_SECRET "$jwt"
  upsert_env "${VO_DIR}/.env" INTEGRATION_SYNC_TOKEN "$token"
  upsert_env "${VO_DIR}/.env" SPRING_PROFILES_ACTIVE dev
  upsert_env "${VO_DIR}/.env" DB_URL "jdbc:mysql://localhost:3306/audit-report-system?useSSL=false&serverTimezone=UTC&allowPublicKeyRetrieval=true"
  upsert_env "${VO_DIR}/.env" DB_USERNAME root
  if [ -n "$mysql_pw" ]; then
    upsert_env "${VO_DIR}/.env" DB_PASSWORD "$mysql_pw"
  fi
  upsert_env "${VO_DIR}/.env" CORS_ALLOWED_ORIGINS "http://localhost:8081,http://127.0.0.1:8081,http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://127.0.0.1:3000"

  info "集成环境已对齐："
  echo "  - JWT_SECRET / INTEGRATION_SYNC_TOKEN 已写入两侧 .env"
  echo "  - 漏洞运营 DB: audit-report-system @ localhost:3306"
  echo ""
  echo "下一步："
  echo "  1. 确保 MySQL 已创建库: CREATE DATABASE IF NOT EXISTS \`audit-report-system\`;"
  echo "  2. 本地开发: ./scripts/dev-integrated.sh"
  echo "  3. Docker 同机: cd AICodeaudit && ./install.sh --standalone"
}

main "$@"
