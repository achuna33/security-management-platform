#!/bin/sh
# 启动 Dify 裸机进程（API / Worker / Web）
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$INSTALL_DIR/paths.sh"
. "$INSTALL_DIR/os-detect.sh"
. "$INSTALL_DIR/lib/services.sh"

detect_install_layout

PID_DIR="$INSTALL_DIR/.pids"
LOG_DIR="$INSTALL_DIR/.logs"
DIFY_ENV="$INSTALL_DIR/.dify-install.env"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

read_dify_dir() {
  if [ -f "$DIFY_ENV" ]; then
    . "$DIFY_ENV"
  fi
  rel="${DIFY_INSTALL_DIR:-dify}"
  case "$rel" in
    /*) echo "$rel" ;;
    *) echo "$ROOT_DIR/$rel" ;;
  esac
}

mkdir -p "$PID_DIR" "$LOG_DIR"
DIFY_DIR="$(read_dify_dir)"

start_bg() {
  _name="$1"
  _cmd="$2"
  _log="$LOG_DIR/${_name}.log"
  if [ -f "$PID_DIR/${_name}.pid" ] && kill -0 "$(cat "$PID_DIR/${_name}.pid")" 2>/dev/null; then
    info "$_name 已在运行"
    return 0
  fi
  : >"$_log"
  sh -c "$_cmd" >>"$_log" 2>&1 &
  echo $! >"$PID_DIR/${_name}.pid"
  sleep 2
  if ! kill -0 "$(cat "$PID_DIR/${_name}.pid")" 2>/dev/null; then
    err "$_name 启动后立即退出，日志:"
    dify_log_tail "$_log" 20
    return 1
  fi
  info "已启动 $_name (pid $(cat "$PID_DIR/${_name}.pid"))"
  return 0
}

if [ ! -d "$DIFY_DIR/api" ]; then
  warn "未找到 Dify 目录: $DIFY_DIR"
  exit 1
fi

if port_open 5432; then
  info "PostgreSQL 5432 OK"
else
  warn "PostgreSQL 未监听 5432"
fi
if port_open 6379; then
  info "Redis 6379 OK"
else
  warn "Redis 未监听 6379"
fi

DIFY_WEB_OK=0

if [ -f "$DIFY_DIR/api/.env" ]; then
  if ! ensure_python311_installed; then
    err "Dify API 需要 Python 3.11–3.12，请执行: sh install/native/retry-install.sh dify"
  elif dify_api_has_uv_lock "$DIFY_DIR"; then
    if ! ensure_uv_installed; then
      err "未找到 uv，请执行: sh install/native/retry-install.sh runtime"
    else
      (cd "$DIFY_DIR/api" && uv run flask db upgrade >>"$LOG_DIR/dify-migrate.log" 2>&1) || true
      start_bg dify-api "cd '$DIFY_DIR/api' && uv run flask run --host 0.0.0.0 --port 5001" \
        || true
      start_bg dify-worker "cd '$DIFY_DIR/api' && uv run celery -A app.celery worker -P gevent -c 1 --loglevel INFO" \
        || warn "dify-worker 启动失败"
    fi
  elif ! command -v poetry >/dev/null 2>&1; then
    err "未找到 poetry/uv，请执行: sh install/native/retry-install.sh runtime"
  else
    _py="$(resolve_python311_bin 2>/dev/null || true)"
    [ -n "$_py" ] && (cd "$DIFY_DIR/api" && poetry env use "$_py" >/dev/null 2>&1 || true)
    (cd "$DIFY_DIR/api" && poetry run flask db upgrade >>"$LOG_DIR/dify-migrate.log" 2>&1) || true
    start_bg dify-api "cd '$DIFY_DIR/api' && poetry run flask run --host 0.0.0.0 --port 5001" \
      || true
    start_bg dify-worker "cd '$DIFY_DIR/api' && poetry run celery -A app.celery worker -P gevent -c 1 --loglevel INFO" \
      || warn "dify-worker 启动失败"
  fi
else
  warn "缺少 $DIFY_DIR/api/.env"
fi

if [ -d "$DIFY_DIR/web" ]; then
  if ! ensure_node_dify; then
    err "Dify Web 需要 Node.js 22+，请执行: sh install/native/retry-install.sh dify"
  else
    if port_open 3000; then
      _wpid=""
      [ -f "$PID_DIR/dify-web.pid" ] && _wpid="$(cat "$PID_DIR/dify-web.pid" 2>/dev/null || true)"
      if [ -z "$_wpid" ] || ! kill -0 "$_wpid" 2>/dev/null; then
        warn "释放占用 3000 的旧 Dify Web 进程"
        _lpid="$(ss -tlnp 2>/dev/null | grep ':3000 ' | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)"
        [ -n "$_lpid" ] && kill "$_lpid" 2>/dev/null || true
        sleep 1
      fi
    fi
    if start_bg dify-web "cd '$DIFY_DIR/web' && HOSTNAME=127.0.0.1 PORT=3000 pnpm start"; then
      DIFY_WEB_OK=1
    fi
  fi
fi

if wait_port 5001 "Dify API" 90; then
  info "Dify API http://127.0.0.1:5001"
else
  warn "Dify API 未就绪"
  warn "常见原因:"
  warn "  1) 依赖未安装 — sh install/native/retry-install.sh dify（Dify 1.11+ 需 uv sync）"
  warn "  2) PostgreSQL/Redis 未启动或 pg_hba 仍为 ident — 见 install-dify-baremetal.sh"
  if [ -f "$LOG_DIR/dify-api.log" ]; then
    warn "dify-api.log 末尾:"
    dify_log_tail "$LOG_DIR/dify-api.log" 20
  fi
fi

if [ "$DIFY_WEB_OK" -eq 1 ] && ! port_open 3000; then
  warn "Dify Web 进程已启动但 3000 未监听，见 $LOG_DIR/dify-web.log"
  dify_log_tail "$LOG_DIR/dify-web.log" 10
fi
