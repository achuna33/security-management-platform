#!/bin/sh
# 在 Docker MySQL 中创建/重置 admin 用户
set -eu
ENV_FILE="${1:-/opt/security-platform/AICodeaudit/.env}"
ADMIN_PW="${2:-eSd9oqEydJ0lMHatkh52}"

MYSQL_ROOT_PW="$(grep '^MYSQL_ROOT_PASSWORD=' "$ENV_FILE" | cut -d= -f2-)"
MYSQL_C="docker exec aicodeaudit-mysql-1 mysql -uroot -p${MYSQL_ROOT_PW} aicodeaudit"

if command -v htpasswd >/dev/null 2>&1; then
  HASH="$(htpasswd -bnBC 10 "" "$ADMIN_PW" | tr -d ':\n')"
elif python3 -c "import bcrypt" 2>/dev/null; then
  HASH="$(python3 -c "import bcrypt; print(bcrypt.hashpw(b'${ADMIN_PW}', bcrypt.gensalt(rounds=10)).decode())")"
else
  # BCrypt for eSd9oqEydJ0lMHatkh52 (htpasswd -bnBC 10)
  if [ "$ADMIN_PW" = "eSd9oqEydJ0lMHatkh52" ]; then
    HASH='$2y$10$eJaL7/Xxw.45jQaR721HZODN42y4tq0qSgH1Y4giZdgHeAzyOpD0K'
  elif [ "$ADMIN_PW" = "123456" ]; then
    HASH='$2a$10$N.zmdr9k7uOCQb376NoUnuTJ8iAt6Z5EHsM8lE9lBOsl7iwy8pL5O'
  else
    echo "无法生成 BCrypt，请安装 httpd-tools 或 python3-bcrypt" >&2
    exit 1
  fi
fi
NOW="$(date '+%Y-%m-%d %H:%M:%S')"

echo "检查 roles 表..."
$MYSQL_C -e "SELECT role_code, enabled FROM roles;" 2>/dev/null || true

echo "创建/更新 admin 用户..."
SQL_FILE="$(mktemp)"
{
  printf "DELETE FROM users WHERE username='admin';\n"
  printf "INSERT INTO users (username, password, email, role, role_code, status, create_time, update_time)\n"
  printf "VALUES ('admin', '%s', 'admin@local.invalid', 'admin', 'ADMIN', 'active', '%s', '%s');\n" "$HASH" "$NOW" "$NOW"
  printf "SELECT id, username, role, role_code, status FROM users WHERE username='admin';\n"
} >"$SQL_FILE"
docker exec -i aicodeaudit-mysql-1 mysql -uroot -p"${MYSQL_ROOT_PW}" aicodeaudit <"$SQL_FILE"
rm -f "$SQL_FILE"

echo "完成。账号: admin  密码: ${ADMIN_PW}"
