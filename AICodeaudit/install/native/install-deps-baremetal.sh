#!/bin/sh
# 裸机 MySQL / Neo4j 安装或检查（终端提问；通常由 install.sh 调用）
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
SQL_FILE="$INSTALL_DIR/sql/init-aicodeaudit.sql"
MYSQL_CREDS_FILE="$INSTALL_DIR/.mysql-install.env"
NEO4J_CREDS_FILE="$INSTALL_DIR/.neo4j-install.env"
. "$INSTALL_DIR/paths.sh"
. "$INSTALL_DIR/prompt-common.sh"
. "$INSTALL_DIR/os-detect.sh"
. "$INSTALL_DIR/lib/services.sh"
. "$INSTALL_DIR/lib/install-secrets.sh"

detect_install_layout
. "$INSTALL_DIR/lib/offline-packages.sh"

# 直接执行本组件脚本时也必须继承发布包的严格离线默认值。
if [ "${AICODEAUDIT_OFFLINE+x}" != "x" ] && [ "${RELEASE_LAYOUT:-0}" -eq 1 ]; then
  export AICODEAUDIT_OFFLINE=1
fi

. "$INSTALL_DIR/lib/offline-network-guard.sh"
enable_offline_network_guard

MYSQL_USER="${MYSQL_USER:-${INSTALL_MYSQL_USER:-root}}"
MYSQL_PASSWORD="${MYSQL_PASSWORD:-${INSTALL_MYSQL_PASSWORD:-}}"
MYSQL_HOST="${MYSQL_HOST:-${INSTALL_MYSQL_HOST:-127.0.0.1}}"
MYSQL_PORT="${MYSQL_PORT:-${INSTALL_MYSQL_PORT:-3306}}"
MYSQL_DATABASE="${MYSQL_DATABASE:-${INSTALL_MYSQL_DATABASE:-aicodeaudit}}"
NEO4J_USER="${NEO4J_USER:-${INSTALL_NEO4J_USER:-neo4j}}"
NEO4J_PASSWORD="${NEO4J_PASSWORD:-${INSTALL_NEO4J_PASSWORD:-}}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

if [ $# -gt 0 ]; then
  warn "请勿使用命令行参数。"
  warn "请执行: sh install/native/install.sh"
  exit 1
fi

DO_MYSQL="${INSTALL_DO_MYSQL:-}"
DO_NEO4J="${INSTALL_DO_NEO4J:-}"
DO_CHECK="${INSTALL_DO_CHECK:-}"

# 单独运行本脚本时，在终端提问
if [ -z "$DO_MYSQL" ] && [ -z "$DO_NEO4J" ] && [ -z "$DO_CHECK" ]; then
  info "裸机数据库安装（无 Docker）"
  if prompt_yes_no "是否安装 MySQL" "y"; then
    DO_MYSQL=1
  else
    DO_MYSQL=0
  fi
  if prompt_yes_no "是否安装 Neo4j" "y"; then
    DO_NEO4J=1
  else
    DO_NEO4J=0
  fi
  if [ "$DO_MYSQL" -eq 0 ] && [ "$DO_NEO4J" -eq 0 ]; then
    if prompt_yes_no "是否仅检查端口" "y"; then
      DO_CHECK=1
    else
      DO_CHECK=0
    fi
  fi
fi

# port_open / wait_port 由 lib/services.sh 提供（优先 /dev/tcp，避免 ncat OpenSSL PRNG 误报）

mysql_ready() {
  if port_open "$MYSQL_PORT"; then
    return 0
  fi
  mysql_run -e "SELECT 1" >/dev/null 2>&1
}

check_services() {
  info "── 连接检查 ──"
  if mysql_ready; then
    if port_open 3306; then
      info "[OK] MySQL 3306"
    else
      info "[OK] MySQL（仅 socket，应用需 JDBC 时请确认已开启 3306）"
    fi
  else
    warn "[--] MySQL 未就绪"
  fi
  if port_open 7687; then
    info "[OK] Neo4j 7687"
  else
    warn "[--] Neo4j 7687 未监听"
  fi
}

wait_mysql_ready() {
  i=0
  while [ "$i" -lt 30 ]; do
    if mysql_ready; then
      return 0
    fi
    i=$((i + 1))
    sleep 2
  done
  err "等待 MySQL 启动超时"
  return 1
}

mysql_client_bin() {
  if command -v mysql >/dev/null 2>&1; then
    command -v mysql
    return 0
  fi
  if command -v mariadb >/dev/null 2>&1; then
    command -v mariadb
    return 0
  fi
  brew_bin="$(resolve_brew 2>/dev/null || true)"
  if [ -n "$brew_bin" ]; then
    candidate="$(dirname "$brew_bin")/mysql"
    if [ -x "$candidate" ]; then
      echo "$candidate"
      return 0
    fi
  fi
  return 1
}

mysql_run() {
  mysql_bin="$(mysql_client_bin 2>/dev/null || true)"
  if [ -z "$mysql_bin" ]; then
    return 1
  fi
  user="${MYSQL_USER:-root}"
  host="${MYSQL_HOST:-127.0.0.1}"
  port="${MYSQL_PORT:-3306}"
  if [ -n "${MYSQL_PASSWORD:-}" ]; then
    if MYSQL_PWD="$MYSQL_PASSWORD" "$mysql_bin" -u "$user" "$@" 2>/dev/null; then
      return 0
    fi
    MYSQL_PWD="$MYSQL_PASSWORD" "$mysql_bin" -u "$user" -h "$host" -P "$port" "$@"
  else
    unset MYSQL_PWD
    if "$mysql_bin" -u "$user" "$@" 2>/dev/null; then
      return 0
    fi
    "$mysql_bin" -u "$user" -h "$host" -P "$port" "$@"
  fi
}

mysql_test_connection() {
  mysql_run -e "SELECT 1" >/dev/null 2>&1
}

random_mysql_password() {
  if command -v openssl >/dev/null 2>&1; then
    printf 'Aa1!%s' "$(openssl rand -hex 10)" | head -c 24
    return 0
  fi
  printf 'Aa1!%s' "$(date +%s%N 2>/dev/null | sha256sum | awk '{print substr($1,1,20)}')"
}

save_mysql_credentials() {
  MYSQL_PASSWORD="$(cred_trim "${MYSQL_PASSWORD:-}")"
  MYSQL_USER="$(cred_trim "${MYSQL_USER:-root}")"
  MYSQL_HOST="$(cred_trim "${MYSQL_HOST:-127.0.0.1}")"
  MYSQL_PORT="$(cred_trim "${MYSQL_PORT:-3306}")"
  MYSQL_DATABASE="$(cred_trim "${MYSQL_DATABASE:-aicodeaudit}")"
  (
    umask 077
    {
      printf 'MYSQL_HOST=%s\n' "$MYSQL_HOST"
      printf 'MYSQL_PORT=%s\n' "$MYSQL_PORT"
      printf 'MYSQL_USER=%s\n' "$MYSQL_USER"
      printf 'MYSQL_PASSWORD=%s\n' "$MYSQL_PASSWORD"
      printf 'MYSQL_DATABASE=%s\n' "$MYSQL_DATABASE"
    } >"$MYSQL_CREDS_FILE"
  )
  save_install_credential MYSQL_HOST "$MYSQL_HOST"
  save_install_credential MYSQL_PORT "$MYSQL_PORT"
  save_install_credential MYSQL_DATABASE "$MYSQL_DATABASE"
  save_install_credential MYSQL_USER "$MYSQL_USER"
  save_install_credential MYSQL_PASSWORD "$MYSQL_PASSWORD"
  info "已保存 MySQL 连接信息"
}

prompt_existing_mysql_credentials() {
  if prompt_noninteractive; then
    return 1
  fi
  if ! prompt_yes_no "检测到已有 MySQL ${MYSQL_PORT}，是否沿用并手工输入连接信息？" "y"; then
    return 1
  fi
  MYSQL_HOST="$(prompt_text "MySQL 主机" "${MYSQL_HOST:-127.0.0.1}")"
  MYSQL_PORT="$(prompt_text "MySQL 端口" "${MYSQL_PORT:-3306}")"
  MYSQL_USER="$(prompt_text "MySQL 账号" "${MYSQL_USER:-root}")"
  MYSQL_PASSWORD="$(prompt_password "MySQL 密码（可留空）")"
  MYSQL_PASSWORD="$(cred_trim "$MYSQL_PASSWORD")"
  MYSQL_DATABASE="$(prompt_text "数据库名" "${MYSQL_DATABASE:-aicodeaudit}")"
  MYSQL_MANUAL_CONNECTION=1
  return 0
}

assign_mysql_random_password() {
  if [ -n "${INSTALL_MYSQL_PASSWORD:-}" ]; then
    MYSQL_USER="${INSTALL_MYSQL_USER:-root}"
    MYSQL_PASSWORD="$(cred_trim "$INSTALL_MYSQL_PASSWORD")"
    return 0
  fi
  if [ -n "${MYSQL_PASSWORD:-}" ]; then
    return 0
  fi
  MYSQL_USER="${MYSQL_USER:-root}"
  MYSQL_PASSWORD="$(random_mysql_password)"
  log_install_secret "MySQL" \
    "MYSQL_USER=${MYSQL_USER}" \
    "MYSQL_PASSWORD=${MYSQL_PASSWORD}"
}

mysql_read_temp_root_password() {
  _line=""
  for _log in /var/log/mysqld.log /var/log/mysql/mysqld.log /var/log/mariadb/mariadb.log; do
    [ -f "$_log" ] || continue
    _line="$(grep -i 'temporary password' "$_log" 2>/dev/null | tail -n1 || true)"
    [ -n "$_line" ] || continue
    printf '%s' "$_line" | awk '{print $NF}' | tr -d '\r'
    return 0
  done
  return 1
}

configure_mysql_root_password() {
  _target="$(cred_trim "$1")"
  [ -n "$_target" ] || return 1
  if verify_and_save_mysql_credentials; then
    return 0
  fi
  MYSQL_USER="${MYSQL_USER:-root}"
  _old=""
  for _old in "" "$(mysql_read_temp_root_password 2>/dev/null || true)"; do
    MYSQL_PASSWORD="$(cred_trim "$_old")"
    if mysql_test_connection; then
      if mysql_run -e "ALTER USER 'root'@'localhost' IDENTIFIED BY '${_target}';" 2>/dev/null \
        || mysql_run -e "ALTER USER root IDENTIFIED BY '${_target}';" 2>/dev/null \
        || mysql_run -e "SET PASSWORD FOR 'root'@'localhost' = PASSWORD('${_target}');" 2>/dev/null; then
        MYSQL_PASSWORD="$_target"
        verify_and_save_mysql_credentials && return 0
      fi
    fi
  done
  MYSQL_PASSWORD="$_target"
  verify_and_save_mysql_credentials
}

verify_and_save_mysql_credentials() {
  MYSQL_USER="${MYSQL_USER:-root}"
  MYSQL_PASSWORD="$(cred_trim "${MYSQL_PASSWORD:-}")"
  if mysql_test_connection; then
    save_mysql_credentials
    return 0
  fi
  return 1
}

mysql_database_name_safe() {
  _db="${1:-}"
  case "$_db" in
    ""|*[!A-Za-z0-9_]*)
      return 1
      ;;
  esac
  return 0
}

ensure_mysql_credentials() {
  assign_mysql_random_password
  if verify_and_save_mysql_credentials; then
    return 0
  fi
  if [ -n "${MYSQL_PASSWORD:-}" ] && configure_mysql_root_password "$MYSQL_PASSWORD"; then
    return 0
  fi
  err "MySQL 凭据无法自动配置（若已有实例请设置 INSTALL_MYSQL_PASSWORD）"
  return 1
}

neo4j_cypher_shell_bin() {
  if command -v cypher-shell >/dev/null 2>&1; then
    command -v cypher-shell
    return 0
  fi
  for _bin in /usr/local/bin/cypher-shell /opt/neo4j/bin/cypher-shell /usr/share/neo4j/bin/cypher-shell; do
    if [ -x "$_bin" ]; then
      printf '%s\n' "$_bin"
      return 0
    fi
  done
  return 1
}

neo4j_run_cypher_shell() {
  _cypher="$(neo4j_cypher_shell_bin 2>/dev/null || true)"
  [ -n "$_cypher" ] || return 1
  _jhome="$(resolve_neo4j_java_home 2>/dev/null || true)"
  if [ -z "$_jhome" ]; then
    _jhome="$(resolve_java11_home 2>/dev/null || true)"
  fi
  if [ -n "$_jhome" ]; then
    env JAVA_HOME="$_jhome" PATH="$_jhome/bin:${PATH:-}" "$_cypher" "$@"
  else
    "$_cypher" "$@"
  fi
}

cred_trim() {
  printf '%s' "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

neo4j_trim_password() {
  cred_trim "$1"
}

neo4j_test_connection() {
  neo4j_cypher_shell_bin >/dev/null 2>&1 || return 1
  if [ -n "${NEO4J_PASSWORD:-}" ]; then
    neo4j_run_cypher_shell -u "${NEO4J_USER:-neo4j}" -p "$NEO4J_PASSWORD" "RETURN 1" >/dev/null 2>&1
  else
    neo4j_run_cypher_shell -u "${NEO4J_USER:-neo4j}" "RETURN 1" >/dev/null 2>&1
  fi
}

neo4j_set_password_via_cypher() {
  _new="$(neo4j_trim_password "$1")"
  _try_old="${2:-}"
  [ -n "$_new" ] || return 1
  if [ -n "$_try_old" ]; then
    if neo4j_run_cypher_shell -u "${NEO4J_USER:-neo4j}" -p "$_try_old" \
      "CALL dbms.security.changePassword('$_new')" >/dev/null 2>&1; then
      NEO4J_PASSWORD="$_new"
      neo4j_test_connection && return 0
    fi
    if neo4j_run_cypher_shell -u "${NEO4J_USER:-neo4j}" -p "$_try_old" -d system \
      "ALTER CURRENT USER SET PASSWORD FROM '$_try_old' TO '$_new'" >/dev/null 2>&1; then
      NEO4J_PASSWORD="$_new"
      neo4j_test_connection && return 0
    fi
    return 1
  fi
  for _try_old in "$NEO4J_PASSWORD" neo4j; do
    [ -n "$_try_old" ] || continue
    [ "$_try_old" = "$_new" ] && continue
    if neo4j_set_password_via_cypher "$_new" "$_try_old"; then
      return 0
    fi
  done
  return 1
}

neo4j_reset_auth_for_install() {
  _pass="$(neo4j_trim_password "$1")"
  [ -n "$_pass" ] || return 1
  warn "Neo4j 凭据无法同步，将重置本地数据并设置新密码（适用于首次安装/测试环境）"
  run_privileged systemctl stop neo4j 2>/dev/null || true
  run_privileged rm -rf /var/lib/neo4j/data
  run_privileged mkdir -p /var/lib/neo4j/data
  fix_neo4j_data_ownership || true
  if ! run_neo4j_admin set-initial-password "$_pass" --require-password-change=false; then
    err "neo4j-admin set-initial-password 失败"
    return 1
  fi
  fix_neo4j_data_ownership || true
  if systemctl_available; then
    run_privileged systemctl enable neo4j 2>/dev/null || true
    run_privileged systemctl start neo4j 2>/dev/null || true
  fi
  wait_port 7687 "Neo4j bolt" 60 || return 1
  NEO4J_PASSWORD="$_pass"
  neo4j_test_connection
}

apply_neo4j_password_to_db() {
  _pass="$(neo4j_trim_password "$1")"
  [ -n "$_pass" ] || return 1
  NEO4J_PASSWORD="$_pass"
  if port_open 7687 && verify_and_save_neo4j_credentials; then
    return 0
  fi
  if port_open 7687 && neo4j_set_password_via_cypher "$_pass"; then
    return 0
  fi
  run_privileged systemctl stop neo4j 2>/dev/null || true
  _set_ok=0
  if run_neo4j_admin set-initial-password "$_pass" --require-password-change=false 2>/dev/null; then
    _set_ok=1
  fi
  if [ "$_set_ok" -eq 0 ]; then
    warn "neo4j-admin 离线设密未成功，尝试在线修改"
    fix_neo4j_data_ownership || true
    run_privileged systemctl start neo4j 2>/dev/null || true
    wait_port 7687 "Neo4j bolt" 60 || return 1
    if neo4j_set_password_via_cypher "$_pass"; then
      return 0
    fi
    neo4j_reset_auth_for_install "$_pass"
    return $?
  fi
  fix_neo4j_data_ownership || true
  if systemctl_available; then
    run_privileged systemctl enable neo4j 2>/dev/null || true
    run_privileged systemctl start neo4j 2>/dev/null || true
  fi
  wait_port 7687 "Neo4j bolt" 60 || return 1
  NEO4J_PASSWORD="$_pass"
  if neo4j_test_connection; then
    return 0
  fi
  neo4j_reset_auth_for_install "$_pass"
}

save_neo4j_credentials() {
  NEO4J_PASSWORD="$(neo4j_trim_password "${NEO4J_PASSWORD:-}")"
  (
    umask 077
    {
      printf 'NEO4J_USER=%s\n' "${NEO4J_USER:-neo4j}"
      printf 'NEO4J_PASSWORD=%s\n' "${NEO4J_PASSWORD:-}"
    } >"$NEO4J_CREDS_FILE"
  )
  save_install_credential NEO4J_URI "bolt://127.0.0.1:7687"
  save_install_credential NEO4J_USER "${NEO4J_USER:-neo4j}"
  save_install_credential NEO4J_PASSWORD "${NEO4J_PASSWORD:-}"
  info "已保存 Neo4j 连接信息"
}

prompt_existing_neo4j_credentials() {
  if prompt_noninteractive; then
    return 1
  fi
  if ! prompt_yes_no "检测到已有 Neo4j 7687，是否沿用并手工输入连接信息？" "y"; then
    return 1
  fi
  NEO4J_USER="$(prompt_text "Neo4j 账号" "${NEO4J_USER:-neo4j}")"
  NEO4J_PASSWORD="$(prompt_password "Neo4j 密码（可留空）")"
  NEO4J_PASSWORD="$(neo4j_trim_password "$NEO4J_PASSWORD")"
  NEO4J_MANUAL_CONNECTION=1
  return 0
}

verify_and_save_neo4j_credentials() {
  NEO4J_USER="${NEO4J_USER:-neo4j}"
  NEO4J_PASSWORD="$(neo4j_trim_password "${NEO4J_PASSWORD:-}")"
  if neo4j_test_connection; then
    save_neo4j_credentials
    return 0
  fi
  return 1
}

neo4j_password_change_requested() {
  [ -n "${INSTALL_NEO4J_PASSWORD:-}" ] || [ -n "${NEO4J_PASSWORD:-}" ]
}

assign_neo4j_random_password() {
  if [ -n "${INSTALL_NEO4J_PASSWORD:-}" ]; then
    NEO4J_USER="${INSTALL_NEO4J_USER:-neo4j}"
    NEO4J_PASSWORD="$(neo4j_trim_password "$INSTALL_NEO4J_PASSWORD")"
    return 0
  fi
  if [ -f "$NEO4J_CREDS_FILE" ]; then
    _u="$(grep '^NEO4J_USER=' "$NEO4J_CREDS_FILE" 2>/dev/null | head -n1 | cut -d= -f2-)"
    _p="$(grep '^NEO4J_PASSWORD=' "$NEO4J_CREDS_FILE" 2>/dev/null | head -n1 | cut -d= -f2-)"
    [ -n "$_u" ] && NEO4J_USER="$_u"
    [ -n "$_p" ] && NEO4J_PASSWORD="$(neo4j_trim_password "$_p")"
    [ -n "${NEO4J_PASSWORD:-}" ] && return 0
  fi
  if [ -n "${NEO4J_PASSWORD:-}" ]; then
    return 0
  fi
  NEO4J_USER="${NEO4J_USER:-neo4j}"
  NEO4J_PASSWORD="$(random_install_password)"
  log_install_secret "Neo4j" \
    "NEO4J_USER=${NEO4J_USER}" \
    "NEO4J_PASSWORD=${NEO4J_PASSWORD}"
  (
    umask 077
    {
      printf 'NEO4J_USER=%s\n' "${NEO4J_USER:-neo4j}"
      printf 'NEO4J_PASSWORD=%s\n' "${NEO4J_PASSWORD:-}"
    } >"$NEO4J_CREDS_FILE"
  )
}

ensure_neo4j_password() {
  NEO4J_USER="${NEO4J_USER:-neo4j}"
  assign_neo4j_random_password
  if verify_and_save_neo4j_credentials; then
    return 0
  fi
  if [ -n "${NEO4J_PASSWORD:-}" ] && apply_neo4j_password_to_db "$NEO4J_PASSWORD"; then
    save_neo4j_credentials
    return 0
  fi
  return 1
}

init_mysql_db() {
  if [ ! -f "$SQL_FILE" ]; then
    err "缺少 $SQL_FILE"
    return 1
  fi

  wait_mysql_ready
  _db="${MYSQL_DATABASE:-aicodeaudit}"
  if ! mysql_database_name_safe "$_db"; then
    err "MySQL 数据库名非法: $_db（仅允许字母、数字、下划线）"
    return 1
  fi

  if mysql_run "$_db" -e "SELECT 1" >/dev/null 2>&1; then
    info "MySQL 数据库已可访问: $_db"
    save_mysql_credentials
    return 0
  fi

  if [ "$_db" = "aicodeaudit" ] && mysql_run <"$SQL_FILE" 2>/dev/null; then
    info "已执行 init-aicodeaudit.sql"
    if [ ! -f "$MYSQL_CREDS_FILE" ]; then
      MYSQL_USER="${MYSQL_USER:-root}"
      MYSQL_PASSWORD="${MYSQL_PASSWORD:-}"
      save_mysql_credentials
    fi
    return 0
  fi

  if [ "$_db" != "aicodeaudit" ] \
    && mysql_run -e "CREATE DATABASE IF NOT EXISTS \`${_db}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;" 2>/dev/null; then
    info "已创建 MySQL 数据库: $_db"
    save_mysql_credentials
    return 0
  fi

  if [ -z "${MYSQL_PASSWORD:-}" ] && run_privileged mysql <"$SQL_FILE" 2>/dev/null; then
    info "已执行 init-aicodeaudit.sql（管理员权限）"
    MYSQL_USER="root"
    MYSQL_PASSWORD=""
    MYSQL_DATABASE="aicodeaudit"
    save_mysql_credentials
    return 0
  fi

  warn "自动初始化失败，尝试自动配置 root 密码"
  if ensure_mysql_credentials; then
    if mysql_run "$_db" -e "SELECT 1" >/dev/null 2>&1; then
      info "MySQL 数据库已可访问: $_db"
      return 0
    fi
    if [ "$_db" = "aicodeaudit" ] && mysql_run <"$SQL_FILE" 2>/dev/null; then
      info "已执行 init-aicodeaudit.sql"
      return 0
    fi
    if [ "$_db" != "aicodeaudit" ] \
      && mysql_run -e "CREATE DATABASE IF NOT EXISTS \`${_db}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;" 2>/dev/null; then
      info "已创建 MySQL 数据库: $_db"
      return 0
    fi
    err "初始化失败，请手动执行: mysql -u $MYSQL_USER -p < $SQL_FILE"
    return 1
  fi
  return 1
}

need_root_msg() {
  warn "此步骤需要管理员权限。"
  warn "请执行: sudo sh install/native/install.sh"
  warn "macOS 也可直接: sh install/native/install.sh（将自动调用 sudo 安装系统包）"
}

pkg_install_failed() {
  step="$1"
  if [ "$(id -u)" -ne 0 ] && ! command -v sudo >/dev/null 2>&1; then
    need_root_msg
  else
    err "$step 失败"
    err "若为 Docker/容器：检查网络、代理(HTTPS_PROXY)、IPv6；Alpine 需能访问 apk 源"
  fi
}

configure_mariadb_alpine_network() {
  srv="/etc/my.cnf.d/mariadb-server.cnf"
  if [ -f "$srv" ] && grep -q '^skip-networking' "$srv" 2>/dev/null; then
    run_privileged sed -i 's/^skip-networking/# skip-networking (disabled by aicodeaudit install)/' "$srv"
  fi
  cfg="/etc/my.cnf.d/aicodeaudit-network.cnf"
  run_privileged sh -c 'cat > /etc/my.cnf.d/aicodeaudit-network.cnf <<EOF
[mysqld]
bind-address=127.0.0.1
port=3306
EOF'
}

stop_mariadb_alpine() {
  if command -v killall >/dev/null 2>&1; then
    run_privileged killall mariadbd mariadbd-safe mysqld_safe 2>/dev/null || true
  fi
  if command -v rc-service >/dev/null 2>&1; then
    run_privileged rc-service mariadb zap 2>/dev/null || true
  fi
  sleep 1
}

start_mariadb_alpine() {
  datadir="/var/lib/mysql"
  if [ ! -d "$datadir/mysql" ]; then
    if command -v mariadb-install-db >/dev/null 2>&1; then
      run_privileged mariadb-install-db --user=mysql --datadir="$datadir" >/dev/null 2>&1 || true
    elif command -v mysql_install_db >/dev/null 2>&1; then
      run_privileged mysql_install_db --user=mysql --datadir="$datadir" >/dev/null 2>&1 || true
    fi
  fi
  configure_mariadb_alpine_network
  stop_mariadb_alpine
  run_privileged mkdir -p /run/mysqld /run/openrc /etc/my.cnf.d
  run_privileged chown mysql:mysql /run/mysqld 2>/dev/null || true
  run_privileged touch /run/openrc/softlevel 2>/dev/null || true
  if command -v rc-service >/dev/null 2>&1; then
    run_privileged rc-service mariadb start 2>/dev/null || true
  elif [ -x /etc/init.d/mariadb ]; then
    run_privileged sh /etc/init.d/mariadb restart 2>/dev/null || run_privileged sh /etc/init.d/mariadb start 2>/dev/null || true
  fi
  if ! mysql_ready && command -v mariadbd-safe >/dev/null 2>&1; then
    run_privileged mariadbd-safe --datadir="$datadir" --user=mysql >/dev/null 2>&1 &
    sleep 3
  fi
}

configure_mysql_network_rhel() {
  run_privileged sh -c 'cat > /etc/my.cnf.d/aicodeaudit-client.cnf <<EOF
[mysqld]
bind-address=127.0.0.1
port=3306
skip-networking=0
EOF'
  run_privileged chmod 755 /etc/my.cnf.d 2>/dev/null || true
  run_privileged chmod 644 /etc/my.cnf.d/aicodeaudit-client.cnf 2>/dev/null || true
  run_privileged systemctl restart mysqld 2>/dev/null \
    || run_privileged systemctl restart mysql 2>/dev/null \
    || true
}

prepare_fresh_mysql() {
  assign_mysql_random_password
  if ! configure_mysql_root_password "$MYSQL_PASSWORD"; then
    err "MySQL root 密码初始化失败"
    return 1
  fi
}

finalize_mysql_rhel_install() {
  # MySQL 8：若数据目录被部分写入但未完成 initialize，需要清空后重新初始化
  ensure_mysql_datadir_initialized || {
    err "MySQL 数据目录初始化失败"
    return 1
  }
  run_privileged systemctl enable --now mysqld 2>/dev/null \
    || run_privileged systemctl enable --now mysql 2>/dev/null \
    || true
  if ! mysql_ready; then
    warn "systemctl 未能拉起 MySQL，尝试直接启动 mysqld"
    start_mysqld_direct || true
    sleep 2
  fi
  if ! wait_mysql_ready; then
    err "MySQL 服务启动失败"
    return 1
  fi
  configure_mysql_network_rhel 2>/dev/null || {
    err "MySQL 网络配置失败"
    return 1
  }
  wait_mysql_ready || return 1
  prepare_fresh_mysql || return 1
  init_mysql_db || return 1
}

ensure_mysql_datadir_initialized() {
  _datadir="/var/lib/mysql"
  if [ -d "$_datadir/mysql" ]; then
    return 0
  fi
  info "初始化 MySQL 数据目录: $_datadir"
  run_privileged mkdir -p "$_datadir"
  # 清理残缺文件（auto.cnf / binlog.index 等），否则 --initialize 会失败
  run_privileged find "$_datadir" -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || \
    run_privileged sh -c "rm -rf ${_datadir:?}/* ${_datadir}/.[!.]* 2>/dev/null || true"
  run_privileged mysqld --initialize-insecure --user=mysql 2>/dev/null \
    || run_privileged /usr/sbin/mysqld --initialize-insecure --user=mysql || return 1
  run_privileged chown -R mysql:mysql "$_datadir" 2>/dev/null || true
  return 0
}

start_mysqld_direct() {
  run_privileged mkdir -p /var/run/mysqld
  run_privileged chown mysql:mysql /var/run/mysqld 2>/dev/null || true
  if command -v mysqld_safe >/dev/null 2>&1; then
    run_privileged mysqld_safe --user=mysql >/dev/null 2>&1 &
    return 0
  fi
  if command -v runuser >/dev/null 2>&1; then
    run_privileged runuser -u mysql -- /usr/sbin/mysqld --daemonize 2>/dev/null && return 0
  fi
  run_privileged su -s /bin/bash mysql -c '/usr/sbin/mysqld --daemonize' 2>/dev/null || return 1
}

install_mysql_repo_rhel() {
  pm="$1"
  bin="$(rhel_pkg_real_bin "$pm" 2>/dev/null || printf '%s\n' "$pm")"
  run_privileged "$bin" install -y mysql-server 2>/dev/null \
    || run_privileged "$bin" install -y mysql-community-server 2>/dev/null
}

install_mysql() {
  pkg="$(detect_pkg)"
  info "── 安装 MySQL ──"
  if ! aicodeaudit_offline_install; then
    prepare_container_network
  fi

  if [ -z "$pkg" ]; then
    err "无法识别系统包管理器"
    err "请手动安装 MySQL，见 docs/install-native-bare-metal.md"
    return 1
  fi

  if mysql_ready; then
    info "MySQL 已运行，跳过安装"
    if [ -f "$MYSQL_CREDS_FILE" ]; then
      _u="$(grep '^MYSQL_USER=' "$MYSQL_CREDS_FILE" 2>/dev/null | head -n1 | cut -d= -f2-)"
      _p="$(grep '^MYSQL_PASSWORD=' "$MYSQL_CREDS_FILE" 2>/dev/null | head -n1 | cut -d= -f2-)"
      _h="$(grep '^MYSQL_HOST=' "$MYSQL_CREDS_FILE" 2>/dev/null | head -n1 | cut -d= -f2-)"
      _po="$(grep '^MYSQL_PORT=' "$MYSQL_CREDS_FILE" 2>/dev/null | head -n1 | cut -d= -f2-)"
      _db="$(grep '^MYSQL_DATABASE=' "$MYSQL_CREDS_FILE" 2>/dev/null | head -n1 | cut -d= -f2-)"
      [ -n "$_h" ] && MYSQL_HOST="$_h"
      [ -n "$_po" ] && MYSQL_PORT="$_po"
      [ -n "$_u" ] && MYSQL_USER="$_u"
      [ -n "$_p" ] && MYSQL_PASSWORD="$(cred_trim "$_p")"
      [ -n "$_db" ] && MYSQL_DATABASE="$_db"
    fi
    if verify_and_save_mysql_credentials; then
      init_mysql_db || true
      return $?
    fi
    if prompt_existing_mysql_credentials; then
      if verify_and_save_mysql_credentials; then
        init_mysql_db || return 1
        return 0
      fi
      err "手工输入的 MySQL 连接信息验证失败，请确认账号具备连接和建库权限"
      return 1
    fi
    if ensure_mysql_credentials && init_mysql_db; then
      return 0
    fi
    err "MySQL 凭据未与实例同步"
    return 1
  fi

  info "检测到包管理器: $pkg"

  case "$pkg" in
    apt)
      if aicodeaudit_offline_install; then
        err "离线模式：Debian/Ubuntu 不支持 MySQL 离线 RPM，请使用 RHEL 系 Linux（如 Rocky 9 / Alibaba Cloud Linux 3）"
        return 1
      fi
      if ! run_privileged apt-get update; then
        pkg_install_failed "apt-get update"
        return 1
      fi
      if ! run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y mysql-server; then
        pkg_install_failed "apt 安装 mysql-server"
        return 1
      fi
      run_privileged sh -c 'systemctl enable --now mysql 2>/dev/null || systemctl enable --now mysqld 2>/dev/null || true'
      wait_mysql_ready
      prepare_fresh_mysql
      init_mysql_db
      ;;
    dnf|yum)
      _mysql_ok=0
      if rhel_system_repos_available "$pkg"; then
        info "检测到可用 $pkg 软件源，优先从仓库安装 MySQL"
        if install_mysql_repo_rhel "$pkg"; then
          info "MySQL 已通过 $pkg 软件源安装"
          _mysql_ok=1
        else
          warn "$pkg 软件源安装 MySQL 失败，改用安装包内本地 RPM"
        fi
      else
        info "未检测到可用 $pkg 软件源，将使用安装包内 MySQL RPM"
      fi
      if [ "$_mysql_ok" -eq 0 ]; then
        if install_mysql_from_offline; then
          info "MySQL 已从安装包本地 RPM 安装"
        else
          err "MySQL 安装失败：软件源不可用/失败，且本地离线包安装失败"
          return 1
        fi
      fi
      if ! finalize_mysql_rhel_install; then
        err "MySQL 初始化失败"
        return 1
      fi
      ;;
    brew)
      if ! resolve_brew >/dev/null 2>&1; then
        err "未安装 Homebrew（https://brew.sh）"
        return 1
      fi
      if ! run_brew install mysql; then
        err "brew install mysql 失败"
        return 1
      fi
      run_brew services start mysql
      wait_mysql_ready
      prepare_fresh_mysql
      init_mysql_db
      ;;
    pacman)
      if ! run_privileged pacman -Sy --noconfirm mysql; then
        pkg_install_failed "pacman 安装 mysql"
        return 1
      fi
      run_privileged systemctl enable --now mysqld 2>/dev/null || true
      wait_mysql_ready
      prepare_fresh_mysql
      init_mysql_db
      ;;
    zypper)
      if ! run_privileged zypper --non-interactive install -y mysql mysql-server; then
        pkg_install_failed "zypper 安装 mysql"
        return 1
      fi
      run_privileged systemctl enable --now mysql 2>/dev/null || run_privileged systemctl enable --now mysqld 2>/dev/null || true
      wait_mysql_ready
      prepare_fresh_mysql
      init_mysql_db
      ;;
    apk)
      prepare_container_network
      if ! run_privileged apk add --no-cache mariadb mariadb-client mariadb-openrc openrc; then
        pkg_install_failed "apk 安装 mariadb"
        return 1
      fi
      start_mariadb_alpine
      wait_mysql_ready
      init_mysql_db
      ;;
    *)
      err "不支持的包管理器: $pkg"
      err "请手动安装 MySQL，见 docs/install-native-bare-metal.md"
      return 1
      ;;
  esac
}

install_neo4j() {
  pkg="$(detect_pkg)"
  info "── 安装 Neo4j ──"
  if ! aicodeaudit_offline_install; then
    prepare_container_network
  fi

  NEO4J_USER="${NEO4J_USER:-neo4j}"
  if [ -f "$NEO4J_CREDS_FILE" ]; then
    _u="$(grep '^NEO4J_USER=' "$NEO4J_CREDS_FILE" 2>/dev/null | head -n1 | cut -d= -f2-)"
    _p="$(grep '^NEO4J_PASSWORD=' "$NEO4J_CREDS_FILE" 2>/dev/null | head -n1 | cut -d= -f2-)"
    [ -n "$_u" ] && NEO4J_USER="$_u"
    [ -n "$_p" ] && NEO4J_PASSWORD="$(neo4j_trim_password "$_p")"
  fi

  if port_open 7687; then
    info "Neo4j 已在 7687 监听，跳过安装"
    if verify_and_save_neo4j_credentials; then
      return 0
    fi
    if prompt_existing_neo4j_credentials; then
      if verify_and_save_neo4j_credentials; then
        return 0
      fi
      err "手工输入的 Neo4j 连接信息验证失败，请确认账号密码可通过 cypher-shell 连接"
      return 1
    fi
    if ensure_neo4j_password; then
      return 0
    fi
    err "Neo4j 密码未与数据库同步"
    return 1
  fi

  if command -v neo4j >/dev/null 2>&1; then
    info "检测到 Neo4j 已安装但未监听 7687，尝试按版本修复 Java、监听地址与数据目录权限..."
    fix_neo4j_data_ownership || true
    configure_neo4j_listen_address || true
    if configure_neo4j_java; then
      run_privileged systemctl restart neo4j 2>/dev/null || true
      if wait_port 7687 "Neo4j bolt" 60; then
        if ensure_neo4j_password; then
          info "Neo4j 已启动"
          return 0
        fi
      fi
    fi
  fi

  case "$pkg" in
    dnf|yum)
      # Neo4j 5.x 需要 JDK 17/21：先装 JDK，再装 Neo4j，避免 systemd/启动落到系统 Java 8
      install_jdk21_from_offline || true
      if aicodeaudit_offline_install; then
        if ! install_neo4j_from_offline; then
          err "离线模式：Neo4j 离线包安装失败（请将 neo4j-community-*-unix.tar.gz 放在与 install.sh 同级目录）"
          return 1
        fi
      else
        sh "$INSTALL_DIR/neo4j/setup-yum-repo.sh" 2>/dev/null || true
        if ! run_privileged "$pkg" install -y 'neo4j-5.26*' 2>/dev/null \
          && ! run_privileged "$pkg" install -y neo4j 2>/dev/null; then
          warn "$pkg 安装 Neo4j 失败，尝试回退离线包"
          if ! install_neo4j_from_offline; then
            err "Neo4j 在线与离线安装均失败"
            return 1
          fi
        fi
      fi
      configure_neo4j_java || ensure_neo4j_java_installed || {
        err "Neo4j Java 运行时未就绪：Neo4j 4.x 需要 Java 11，Neo4j 5.x 需要 Java 17/21"
        return 1
      }
      configure_neo4j_listen_address || true
      _neo4j_jhome="$(resolve_neo4j_java_home 2>/dev/null || true)"
      if [ -z "${_neo4j_jhome:-}" ]; then
        err "无法解析 Neo4j 所需 JDK（17/21）"
        return 1
      fi
      export NEO4J_JAVA_HOME="$_neo4j_jhome" JAVA_HOME="$_neo4j_jhome"
      if ! run_privileged systemctl start neo4j 2>/dev/null; then
        if [ -x /opt/neo4j/bin/neo4j ]; then
          run_privileged env JAVA_HOME="$_neo4j_jhome" NEO4J_JAVA_HOME="$_neo4j_jhome" \
            PATH="${_neo4j_jhome}/bin:${PATH:-}" /opt/neo4j/bin/neo4j start 2>/dev/null || true
        else
          run_privileged env JAVA_HOME="$_neo4j_jhome" neo4j-admin server start 2>/dev/null || true
        fi
      fi
      ;;
    apt)
      if aicodeaudit_offline_install; then
        err "离线模式：Neo4j 离线包安装失败（请将 neo4j-community-*-unix.tar.gz 放在与 install.sh 同级目录）"
        return 1
      fi
      warn "Debian/Ubuntu 请添加 Neo4j APT 源: https://neo4j.com/docs/operations-manual/current/installation/linux/debian/"
      run_privileged apt-get install -y neo4j 2>/dev/null || return 1
      configure_neo4j_java || return 1
      configure_neo4j_listen_address || true
      ;;
    brew)
      if aicodeaudit_offline_install; then
        err "离线模式：Neo4j 离线包安装失败（请将 neo4j-community-*-unix.tar.gz 放在与 install.sh 同级目录）"
        return 1
      fi
      if ! resolve_brew >/dev/null 2>&1; then
        err "未安装 Homebrew"
        return 1
      fi
      run_brew install neo4j
      run_brew services start neo4j
      ;;
    *)
      warn "请手动安装 Neo4j，见 docs/install-native-bare-metal.md"
      return 1
      ;;
  esac

  if neo4j_password_change_requested; then
    assign_neo4j_random_password
    NEO4J_PASSWORD="$(neo4j_trim_password "$NEO4J_PASSWORD")"
    if ! apply_neo4j_password_to_db "$NEO4J_PASSWORD"; then
      err "Neo4j 密码设置或连接验证失败"
      return 1
    fi
    save_neo4j_credentials
  else
    if ! ensure_neo4j_password; then
      err "Neo4j 初始密码设置或连接验证失败"
      return 1
    fi
  fi
  info "Neo4j 安装完成"
  return 0
}

if [ "$DO_CHECK" = "1" ]; then
  check_services
fi

DEPS_FAIL=0

if [ "$DO_MYSQL" = "1" ]; then
  if install_mysql; then
    :
  else
    err "MySQL 安装未完成"
    DEPS_FAIL=1
  fi
fi

if [ "$DO_NEO4J" = "1" ]; then
  if install_neo4j; then
    :
  else
    warn "Neo4j 安装未完成"
    DEPS_FAIL=1
  fi
fi

if [ "$DO_MYSQL" = "1" ] || [ "$DO_NEO4J" = "1" ]; then
  echo ""
  check_services
  if [ "$DEPS_FAIL" -eq 0 ]; then
    . "$INSTALL_DIR/paths.sh"
    detect_install_layout
    . "$INSTALL_DIR/lib/sync-credentials.sh"
    if sync_backend_credentials; then
      info "已将数据库凭据同步到 application-local.properties（若文件已存在）"
    fi
  fi
fi

if [ "$DO_MYSQL" != "1" ] && [ "$DO_NEO4J" != "1" ] && [ "$DO_CHECK" != "1" ]; then
  info "未执行数据库相关操作"
fi

exit "$DEPS_FAIL"
