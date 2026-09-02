#!/usr/bin/env bash
# 漏洞管理平台（code-audit-report-system）一键初始化 MySQL
#
# 交互输入连接信息，创建空库并写入项目根目录 .env。
# 表结构 / 权限 / 默认管理员由后端首次启动（ddl-auto=update + seed）自动完成，无需导入 SQL。
#
# 用法:
#   ./scripts/init-mysql.sh
# 非交互（CI / 自动化）:
#   MYSQL_HOST=127.0.0.1 MYSQL_PORT=3306 MYSQL_USER=root MYSQL_PASSWORD=secret \
#   MYSQL_DATABASE=audit-report-system ./scripts/init-mysql.sh --yes

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ROOT_DIR}/.env"
ENV_EXAMPLE="${ROOT_DIR}/.env.example"
ASSUME_YES=0

for arg in "$@"; do
  case "$arg" in
    -y|--yes) ASSUME_YES=1 ;;
    -h|--help)
      sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
  esac
done

if ! command -v mysql >/dev/null 2>&1; then
  echo "错误: 未找到 mysql 客户端，请先安装 MySQL Client。" >&2
  exit 1
fi

prompt() {
  local var_name="$1"
  local label="$2"
  local default="${3:-}"
  local secret="${4:-0}"
  local current="${!var_name:-}"
  local input=""

  if [[ -n "$current" ]]; then
    return 0
  fi

  if [[ "$secret" == "1" ]]; then
    if [[ -n "$default" ]]; then
      read -r -s -p "${label} [已设置默认值，回车沿用]: " input
    else
      read -r -s -p "${label}: " input
    fi
    echo
  else
    if [[ -n "$default" ]]; then
      read -r -p "${label} [${default}]: " input
      input="${input:-$default}"
    else
      read -r -p "${label}: " input
    fi
  fi

  if [[ -z "$input" && -n "$default" && "$secret" == "1" ]]; then
    input="$default"
  fi
  printf -v "$var_name" '%s' "$input"
}

echo "=== 漏洞管理平台 · MySQL 初始化 ==="
echo "项目目录: ${ROOT_DIR}"
echo

MYSQL_HOST="${MYSQL_HOST:-}"
MYSQL_PORT="${MYSQL_PORT:-}"
MYSQL_USER="${MYSQL_USER:-}"
MYSQL_PASSWORD="${MYSQL_PASSWORD:-}"
MYSQL_DATABASE="${MYSQL_DATABASE:-}"
JWT_SECRET="${JWT_SECRET:-}"

prompt MYSQL_HOST "MySQL 主机" "127.0.0.1"
prompt MYSQL_PORT "MySQL 端口" "3306"
prompt MYSQL_USER "MySQL 用户名" "root"
prompt MYSQL_PASSWORD "MySQL 密码" "" 1
prompt MYSQL_DATABASE "数据库名" "audit-report-system"

if [[ -z "${MYSQL_PASSWORD}" ]]; then
  echo "警告: 密码为空，将以空密码连接。" >&2
fi

if [[ -z "${JWT_SECRET}" ]]; then
  if command -v openssl >/dev/null 2>&1; then
    JWT_SECRET="$(openssl rand -hex 32)"
  else
    JWT_SECRET="dev-$(date +%s)-change-me"
  fi
fi

JDBC_URL="jdbc:mysql://${MYSQL_HOST}:${MYSQL_PORT}/${MYSQL_DATABASE}?useSSL=false&serverTimezone=UTC&allowPublicKeyRetrieval=true&characterEncoding=utf8"

echo
echo "将执行:"
echo "  1) 连接 ${MYSQL_USER}@${MYSQL_HOST}:${MYSQL_PORT}"
echo "  2) CREATE DATABASE IF NOT EXISTS \`${MYSQL_DATABASE}\` (utf8mb4)"
echo "  3) 写入 ${ENV_FILE}"
echo

if [[ "$ASSUME_YES" -ne 1 ]]; then
  read -r -p "确认继续? [Y/n] " confirm
  confirm="${confirm:-Y}"
  if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
    echo "已取消。"
    exit 0
  fi
fi

MYSQL_ARGS=(
  -h "${MYSQL_HOST}"
  -P "${MYSQL_PORT}"
  -u "${MYSQL_USER}"
)
export MYSQL_PWD="${MYSQL_PASSWORD}"

echo "→ 测试连接..."
if ! mysql "${MYSQL_ARGS[@]}" -e "SELECT 1" >/dev/null; then
  echo "错误: 无法连接 MySQL，请检查地址、账号与密码。" >&2
  unset MYSQL_PWD
  exit 1
fi

echo "→ 创建数据库 \`${MYSQL_DATABASE}\`..."
mysql "${MYSQL_ARGS[@]}" -e "CREATE DATABASE IF NOT EXISTS \`${MYSQL_DATABASE}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
unset MYSQL_PWD

echo "→ 写入 ${ENV_FILE}..."
if [[ -f "${ENV_FILE}" ]]; then
  cp "${ENV_FILE}" "${ENV_FILE}.bak.$(date +%Y%m%d%H%M%S)"
  echo "  (已备份原 .env)"
elif [[ -f "${ENV_EXAMPLE}" ]]; then
  cp "${ENV_EXAMPLE}" "${ENV_FILE}"
fi

upsert_env() {
  local key="$1"
  local value="$2"
  local file="$3"
  local tmp
  tmp="$(mktemp)"
  if [[ -f "$file" ]]; then
    # Drop existing key lines, then append the new value (safe for & / special chars).
    grep -vE "^${key}=" "$file" > "$tmp" || true
  else
    : > "$tmp"
  fi
  printf '%s=%s\n' "$key" "$value" >> "$tmp"
  mv "$tmp" "$file"
}

touch "${ENV_FILE}"
upsert_env "SPRING_PROFILES_ACTIVE" "dev" "${ENV_FILE}"
upsert_env "DB_URL" "${JDBC_URL}" "${ENV_FILE}"
upsert_env "DB_USERNAME" "${MYSQL_USER}" "${ENV_FILE}"
upsert_env "DB_PASSWORD" "${MYSQL_PASSWORD}" "${ENV_FILE}"
upsert_env "JWT_SECRET" "${JWT_SECRET}" "${ENV_FILE}"

echo
echo "=== 初始化完成 ==="
echo "数据库已就绪（空库）。表结构与默认数据请启动后端自动生成。"
echo
echo "启动后端示例:"
echo "  cd ${ROOT_DIR}"
echo "  set -a && source .env && set +a"
echo "  cd backend-java && mvn spring-boot:run -Dspring-boot.run.profiles=dev"
echo
echo "默认管理员（首次启动 seed）: admin / 123456"
echo "前端: cd frontend && npm run dev  →  http://127.0.0.1:3000"
echo
