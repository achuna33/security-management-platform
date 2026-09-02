#!/usr/bin/env bash
# 包内便携 MySQL 启停/初始化（无需系统 yum/dnf）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MYSQL_BASE="${MYSQL_BASE:-$ROOT/runtime/mysql}"
MYSQL_DATA="${MYSQL_DATA:-$ROOT/data/mysql}"
MYSQL_TMP="${MYSQL_TMP:-$ROOT/data/mysql-tmp}"
MYSQL_FILES="${MYSQL_FILES:-$ROOT/data/mysql-files}"
MYSQL_PORT="${MYSQL_PORT:-13306}"
MYSQL_SOCKET="${MYSQL_SOCKET:-$MYSQL_DATA/mysql.sock}"
MYSQL_PID="${MYSQL_PID:-$ROOT/logs/mysql.pid}"
MYSQL_LOG="${MYSQL_LOG:-$ROOT/logs/mysql.log}"
MYSQL_CNF="${MYSQL_CNF:-$ROOT/config/my.cnf}"
RUNTIME_LIB="${RUNTIME_LIB:-$ROOT/runtime/lib}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

# RPM 组装布局：插件与消息目录相对 basedir
lc_dir="$MYSQL_BASE/share/mysql-8.0"
plugin_dir="$MYSQL_BASE/lib/plugin"
if [ ! -d "$lc_dir" ] && [ -d "$MYSQL_BASE/share/mysql" ]; then
  lc_dir="$MYSQL_BASE/share/mysql"
fi
if [ ! -f "$lc_dir/english/errmsg.sys" ] && [ -f "$MYSQL_BASE/share/english/errmsg.sys" ]; then
  lc_dir="$MYSQL_BASE/share"
fi

export LD_LIBRARY_PATH="$RUNTIME_LIB:$MYSQL_BASE/lib:$MYSQL_BASE/lib/private:${LD_LIBRARY_PATH:-}"
if [ -d "$RUNTIME_LIB/ossl-modules" ]; then
  export OPENSSL_MODULES="${OPENSSL_MODULES:-$RUNTIME_LIB/ossl-modules}"
fi

mysql_bin() {
  if [ -x "$MYSQL_BASE/bin/mysqld" ]; then
    echo "$MYSQL_BASE/bin"
  else
    err "未找到包内 MySQL: $MYSQL_BASE/bin/mysqld"
    exit 1
  fi
}

write_cnf() {
  mkdir -p "$(dirname "$MYSQL_CNF")" "$MYSQL_DATA" "$MYSQL_TMP" "$MYSQL_FILES" "$ROOT/logs"
  chmod 700 "$MYSQL_FILES" 2>/dev/null || true
  mysql_user_option=""
  if [ "$(id -u)" -eq 0 ]; then
    mysql_user_option="user=root"
  fi
  cat > "$MYSQL_CNF" <<EOF
[mysqld]
basedir=$MYSQL_BASE
datadir=$MYSQL_DATA
tmpdir=$MYSQL_TMP
secure-file-priv=$MYSQL_FILES
$mysql_user_option
port=$MYSQL_PORT
socket=$MYSQL_SOCKET
pid-file=$MYSQL_PID
log-error=$MYSQL_LOG
bind-address=127.0.0.1
character-set-server=utf8mb4
collation-server=utf8mb4_unicode_ci
default-authentication-plugin=mysql_native_password
mysqlx=0
max_connections=200
innodb_buffer_pool_size=256M
lc-messages-dir=$lc_dir
plugin-dir=$plugin_dir

[client]
port=$MYSQL_PORT
socket=$MYSQL_SOCKET
default-character-set=utf8mb4

[mysql]
default-character-set=utf8mb4

[mysqladmin]
port=$MYSQL_PORT
socket=$MYSQL_SOCKET
EOF
}

is_running() {
  if [ -f "$MYSQL_PID" ]; then
    pid="$(cat "$MYSQL_PID" 2>/dev/null || true)"
    if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

mysql_ping() {
  BIN="$(mysql_bin)"
  [ -S "$MYSQL_SOCKET" ] || return 1
  if "$BIN/mysqladmin" --defaults-file="$MYSQL_CNF" -uroot ping >/dev/null 2>&1; then
    return 0
  fi
  if [ -n "${MYSQL_ROOT_PASSWORD:-}" ] \
    && MYSQL_PWD="$MYSQL_ROOT_PASSWORD" "$BIN/mysqladmin" --defaults-file="$MYSQL_CNF" -uroot ping >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

cleanup_stale_runtime_files() {
  if mysql_ping; then
    return 0
  fi
  if [ -f "$MYSQL_PID" ] && ! is_running; then
    rm -f "$MYSQL_PID"
  fi
  if [ -S "$MYSQL_SOCKET" ] || [ -e "${MYSQL_SOCKET}.lock" ]; then
    warn "清理陈旧 MySQL socket: $MYSQL_SOCKET"
    rm -f "$MYSQL_SOCKET" "${MYSQL_SOCKET}.lock"
  fi
}

cmd_init() {
  BIN="$(mysql_bin)"
  write_cnf
  if [ -d "$MYSQL_DATA/mysql" ]; then
    info "MySQL 数据目录已初始化: $MYSQL_DATA"
    return 0
  fi
  info "初始化 MySQL 数据目录 ..."
  if ! "$BIN/mysqld" --defaults-file="$MYSQL_CNF" --initialize-insecure >>"$MYSQL_LOG" 2>&1; then
    err "MySQL 初始化失败，请查看 $MYSQL_LOG"
    tail -n 40 "$MYSQL_LOG" 2>/dev/null || true
    exit 1
  fi
  info "MySQL 初始化完成"
}

cmd_start() {
  BIN="$(mysql_bin)"
  write_cnf
  if [ ! -d "$MYSQL_DATA/mysql" ]; then
    cmd_init
  fi
  if is_running; then
    info "MySQL 已在运行 (pid=$(cat "$MYSQL_PID"))"
    return 0
  fi
  if mysql_ping; then
    info "MySQL 已在运行 (socket=$MYSQL_SOCKET)"
    return 0
  fi
  cleanup_stale_runtime_files
  info "启动 MySQL (port=$MYSQL_PORT) ..."
  nohup "$BIN/mysqld" --defaults-file="$MYSQL_CNF" >>"$MYSQL_LOG" 2>&1 &
  bgpid=$!
  for _ in $(seq 1 90); do
    if mysql_ping; then
      if [ ! -f "$MYSQL_PID" ]; then
        echo "$bgpid" >"$MYSQL_PID"
      fi
      info "MySQL 已启动 (port=$MYSQL_PORT)"
      return 0
    fi
    if ! kill -0 "$bgpid" 2>/dev/null; then
      err "MySQL 启动失败，请查看 $MYSQL_LOG"
      tail -n 50 "$MYSQL_LOG" 2>/dev/null || true
      exit 1
    fi
    sleep 1
  done
  err "MySQL 启动超时，请查看 $MYSQL_LOG"
  tail -n 50 "$MYSQL_LOG" 2>/dev/null || true
  exit 1
}

cmd_stop() {
  BIN="$(mysql_bin)"
  write_cnf
  if ! is_running && ! mysql_ping; then
    warn "MySQL 未运行"
    rm -f "$MYSQL_PID" "$MYSQL_SOCKET" "${MYSQL_SOCKET}.lock"
    return 0
  fi
  info "停止 MySQL ..."
  if [ -S "$MYSQL_SOCKET" ]; then
    if [ -n "${MYSQL_ROOT_PASSWORD:-}" ]; then
      MYSQL_PWD="$MYSQL_ROOT_PASSWORD" "$BIN/mysqladmin" --defaults-file="$MYSQL_CNF" -uroot shutdown 2>/dev/null || true
    else
      "$BIN/mysqladmin" --defaults-file="$MYSQL_CNF" -uroot shutdown 2>/dev/null || true
    fi
  fi
  if [ -f "$MYSQL_PID" ]; then
    pid="$(cat "$MYSQL_PID" 2>/dev/null || true)"
    if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
      for _ in $(seq 1 20); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
      done
      if kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        sleep 2
        kill -9 "$pid" 2>/dev/null || true
      fi
    fi
  fi
  rm -f "$MYSQL_PID" "$MYSQL_SOCKET" "${MYSQL_SOCKET}.lock"
  info "MySQL 已停止"
}

cmd_status() {
  if is_running; then
    echo "MySQL: 运行中 (pid=$(cat "$MYSQL_PID") port=$MYSQL_PORT)"
  else
    echo "MySQL: 未运行"
  fi
}

cmd_sql() {
  BIN="$(mysql_bin)"
  write_cnf
  if [ ! -S "$MYSQL_SOCKET" ]; then
    err "MySQL 未启动（无 socket）"
    exit 1
  fi
  sql="${1:-}"
  [ -n "$sql" ] || { err "用法: mysql.sh sql 'SQL...'"; exit 1; }
  if [ -n "${MYSQL_ROOT_PASSWORD:-}" ]; then
    MYSQL_PWD="$MYSQL_ROOT_PASSWORD" "$BIN/mysql" --defaults-file="$MYSQL_CNF" -uroot -e "$sql"
  else
    "$BIN/mysql" --defaults-file="$MYSQL_CNF" -uroot -e "$sql"
  fi
}

cmd_wait() {
  BIN="$(mysql_bin)"
  write_cnf
  for _ in $(seq 1 90); do
    if [ -S "$MYSQL_SOCKET" ]; then
      if "$BIN/mysqladmin" --defaults-file="$MYSQL_CNF" -uroot ping >/dev/null 2>&1; then
        return 0
      fi
      if [ -n "${MYSQL_ROOT_PASSWORD:-}" ] \
        && MYSQL_PWD="$MYSQL_ROOT_PASSWORD" "$BIN/mysqladmin" --defaults-file="$MYSQL_CNF" -uroot ping >/dev/null 2>&1; then
        return 0
      fi
    fi
    sleep 1
  done
  err "等待 MySQL 就绪超时"
  exit 1
}

case "${1:-}" in
  init)   cmd_init ;;
  start)  cmd_start ;;
  stop)   cmd_stop ;;
  status) cmd_status ;;
  wait)   cmd_wait ;;
  sql)    shift; cmd_sql "$@" ;;
  *)
    echo "用法: $(basename "$0") {init|start|stop|status|wait|sql}"
    exit 1
    ;;
esac
