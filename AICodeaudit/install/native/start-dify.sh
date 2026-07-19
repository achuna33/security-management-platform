#!/bin/sh
# 启动 Dify 裸机进程（API / Worker / Web）
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$INSTALL_DIR/paths.sh"
. "$INSTALL_DIR/os-detect.sh"
. "$INSTALL_DIR/lib/services.sh"

detect_install_layout

. "$INSTALL_DIR/lib/offline-packages.sh"

PID_DIR="$INSTALL_DIR/.pids"
LOG_DIR="$INSTALL_DIR/.logs"
DIFY_ENV="$INSTALL_DIR/.dify-install.env"
PLUGIN_ENV="$INSTALL_DIR/.dify-plugin-daemon.env"
SANDBOX_ENV="$INSTALL_DIR/.dify-sandbox.env"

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

resolve_dify_public_host() {
  _host="${DIFY_PUBLIC_HOST:-}"
  if [ -z "$_host" ] && command -v curl >/dev/null 2>&1; then
    for _url in \
      http://100.100.100.200/latest/meta-data/eipv4 \
      http://100.100.100.200/latest/meta-data/public-ipv4; do
      _host="$(curl --connect-timeout 1 -fsS "$_url" 2>/dev/null | head -n1 | tr -d '\r' || true)"
      case "$_host" in
        ""|*" "*|*"<"*|*"not found"*|*"Not Found"*) _host="" ;;
        *) break ;;
      esac
    done
  fi
  if [ -z "$_host" ]; then
    _host="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  _host="${_host:-127.0.0.1}"
  _host="${_host#http://}"
  _host="${_host#https://}"
  _host="${_host%%/*}"
  printf '%s\n' "$_host"
}

mkdir -p "$PID_DIR" "$LOG_DIR"
DIFY_DIR="$(read_dify_dir)"
SANDBOX_BIN="$DIFY_DIR/sandbox/dify-sandbox"

sandbox_wrapper_ready() {
  [ -x "$SANDBOX_BIN" ] || return 1
  [ -x "$DIFY_DIR/sandbox/rootfs/main" ] || return 1
  grep -q 'exec chroot .* /main' "$SANDBOX_BIN" 2>/dev/null
}

ensure_dify_sandbox_wrapper() {
  if sandbox_wrapper_ready; then
    return 0
  fi

  _src="$(find_dify_sandbox_dir 2>/dev/null || true)"
  if [ -z "${_src:-}" ]; then
    if [ -x "$SANDBOX_BIN" ] && file "$SANDBOX_BIN" 2>/dev/null | grep -q 'ELF'; then
      err "Dify Sandbox 当前为宿主 ELF 二进制，可能依赖目标机没有的 GLIBC；且未找到 rootfs.tar.gz 离线资源"
    fi
    return 1
  fi

  warn "Dify Sandbox wrapper/rootfs 不完整，使用离线 rootfs 重建: $_src"
  rm -rf "$DIFY_DIR/sandbox/rootfs"
  mkdir -p "$DIFY_DIR/sandbox/rootfs"
  tar -xzf "$_src/rootfs.tar.gz" -C "$DIFY_DIR/sandbox/rootfs"
  [ -x "$DIFY_DIR/sandbox/rootfs/main" ] || {
    err "Dify Sandbox rootfs 缺少 /main: $_src/rootfs.tar.gz"
    return 1
  }
  sed "s|SANDBOX_ROOTFS_PLACEHOLDER|$DIFY_DIR/sandbox/rootfs|g" \
    "$INSTALL_DIR/templates/dify-sandbox-wrapper.sh" >"$SANDBOX_BIN"
  chmod +x "$SANDBOX_BIN"
  info "Dify Sandbox 已切换为 rootfs/chroot 启动方式"
}

start_bg() {
  _name="$1"
  _cmd="$2"
  _log="$LOG_DIR/${_name}.log"
  if [ -f "$PID_DIR/${_name}.pid" ] && kill -0 "$(cat "$PID_DIR/${_name}.pid")" 2>/dev/null; then
    info "$_name 已在运行"
    return 0
  fi
  : >"$_log"
  if command -v setsid >/dev/null 2>&1; then
    nohup setsid sh -c "$_cmd" </dev/null >>"$_log" 2>&1 &
  else
    nohup sh -c "$_cmd" </dev/null >>"$_log" 2>&1 &
  fi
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

dify_api_python() {
  if [ -x "$DIFY_DIR/api/.venv/bin/python" ]; then
    printf '%s\n' "$DIFY_DIR/api/.venv/bin/python"
    return 0
  fi
  resolve_python311_bin
}

dify_api_env_prefix() {
  if [ -d "$DIFY_DIR/api/.venv/bin" ]; then
    printf 'PATH=%s:%s VIRTUAL_ENV=%s ' "$DIFY_DIR/api/.venv/bin" '${PATH}' "$DIFY_DIR/api/.venv"
  fi
}

remove_macos_metadata_files() {
  _dir="$1"
  [ -d "$_dir" ] || return 0
  _count="$(find "$_dir" \( -name '.DS_Store' -o -name '._*' -o -name '__MACOSX' \) -print 2>/dev/null | wc -l | tr -d '[:space:]')"
  if [ "${_count:-0}" -gt 0 ]; then
    warn "清理 Dify 中的 macOS 元数据文件: ${_count} 个"
    find "$_dir" -depth \( -name '.DS_Store' -o -name '._*' -o -name '__MACOSX' \) -exec rm -rf {} + 2>/dev/null || true
  fi
  ! find "$_dir" \( -name '.DS_Store' -o -name '._*' -o -name '__MACOSX' \) -print -quit 2>/dev/null | grep -q .
}

run_dify_migration() {
  : >"$LOG_DIR/dify-migrate.log"
  info "初始化/升级 Dify 数据库..."
  if (cd "$DIFY_DIR/api" && "$@") >>"$LOG_DIR/dify-migrate.log" 2>&1; then
    info "Dify 数据库迁移完成"
    return 0
  fi
  err "Dify 数据库迁移失败，停止启动 Dify API/Worker"
  dify_log_tail "$LOG_DIR/dify-migrate.log" 30
  return 1
}

if [ ! -d "$DIFY_DIR/api" ]; then
  warn "未找到 Dify 目录: $DIFY_DIR"
  exit 1
fi
remove_macos_metadata_files "$DIFY_DIR" || {
  err "Dify 元数据清理失败"
  exit 1
}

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

if systemctl_available; then
  run_privileged systemctl start postgresql redis squid weaviate 2>/dev/null || true
fi
if ! port_open 3128; then
  err "Squid SSRF Proxy 未监听 3128"
  exit 1
fi
if ! wait_http "http://127.0.0.1:8080/v1/.well-known/ready" 45; then
  err "Weaviate 未就绪"
  exit 1
fi
if [ ! -f "$SANDBOX_ENV" ]; then
  err "Dify Sandbox 未安装，请执行: sh install/native/retry-install.sh dify"
  exit 1
fi
ensure_dify_sandbox_wrapper || {
  err "Dify Sandbox rootfs/wrapper 修复失败，请确认 third-party/dify-sandbox/<arch>/rootfs.tar.gz 已打入离线包"
  exit 1
}
if ! port_open 8194; then
  start_bg dify-sandbox \
    "set -a; . '$SANDBOX_ENV'; set +a; cd '$DIFY_DIR/sandbox'; exec '$SANDBOX_BIN'" || exit 1
fi
if ! wait_http "http://127.0.0.1:8194/health" 60; then
  err "Dify Sandbox 未就绪，日志: $LOG_DIR/dify-sandbox.log"
  dify_log_tail "$LOG_DIR/dify-sandbox.log" 40
  exit 1
fi
info "Dify Sandbox http://127.0.0.1:8194"

DIFY_WEB_OK=0

if [ -f "$DIFY_DIR/api/.env" ]; then
  if ! ensure_python311_installed; then
    err "Dify API 需要 Python 3.11–3.12，请执行: sh install/native/retry-install.sh dify"
  elif dify_api_prebuilt "$DIFY_DIR"; then
    _api_py="$(dify_api_python)"
    _api_env="$(dify_api_env_prefix)"
    run_dify_migration env PATH="$DIFY_DIR/api/.venv/bin:$PATH" VIRTUAL_ENV="$DIFY_DIR/api/.venv" \
      "$_api_py" -m flask db upgrade || exit 1
    start_bg dify-api "cd '$DIFY_DIR/api' && ${_api_env}'$_api_py' -m gunicorn --bind 0.0.0.0:5001 --workers 1 --worker-class gevent --worker-connections 10 --timeout 200 app:app" \
      || true
    start_bg dify-worker "cd '$DIFY_DIR/api' && ${_api_env}'$_api_py' -m celery -A celery_entrypoint.celery worker -P gevent -c 1 --max-tasks-per-child 50 --loglevel INFO -Q dataset,priority_dataset,priority_pipeline,pipeline,mail,ops_trace,app_deletion,plugin,workflow_storage,conversation,workflow,schedule_poller,schedule_executor,triggered_workflow_dispatcher,trigger_refresh_executor,retention --prefetch-multiplier=1" \
      || warn "dify-worker 启动失败"
    start_bg dify-worker-beat "cd '$DIFY_DIR/api' && ${_api_env}'$_api_py' -m celery -A app.celery beat --loglevel INFO" \
      || warn "dify-worker-beat 启动失败"
  elif dify_api_has_uv_lock "$DIFY_DIR"; then
    if ! ensure_uv_installed; then
      err "未找到 uv，请执行: sh install/native/retry-install.sh runtime"
    else
      run_dify_migration uv run flask db upgrade || exit 1
      start_bg dify-api "cd '$DIFY_DIR/api' && uv run python -m gunicorn --bind 0.0.0.0:5001 --workers 1 --worker-class gevent --worker-connections 10 --timeout 200 app:app" \
        || true
      start_bg dify-worker "cd '$DIFY_DIR/api' && uv run celery -A celery_entrypoint.celery worker -P gevent -c 1 --max-tasks-per-child 50 --loglevel INFO -Q dataset,priority_dataset,priority_pipeline,pipeline,mail,ops_trace,app_deletion,plugin,workflow_storage,conversation,workflow,schedule_poller,schedule_executor,triggered_workflow_dispatcher,trigger_refresh_executor,retention --prefetch-multiplier=1" \
        || warn "dify-worker 启动失败"
      start_bg dify-worker-beat "cd '$DIFY_DIR/api' && uv run celery -A app.celery beat --loglevel INFO" \
        || warn "dify-worker-beat 启动失败"
    fi
  elif ! command -v poetry >/dev/null 2>&1; then
    err "未找到 poetry/uv，请执行: sh install/native/retry-install.sh runtime"
  else
    _py="$(resolve_python311_bin 2>/dev/null || true)"
    [ -n "$_py" ] && (cd "$DIFY_DIR/api" && poetry env use "$_py" >/dev/null 2>&1 || true)
    run_dify_migration poetry run flask db upgrade || exit 1
    start_bg dify-api "cd '$DIFY_DIR/api' && poetry run python -m gunicorn --bind 0.0.0.0:5001 --workers 1 --worker-class gevent --worker-connections 10 --timeout 200 app:app" \
      || true
    start_bg dify-worker "cd '$DIFY_DIR/api' && poetry run celery -A celery_entrypoint.celery worker -P gevent -c 1 --max-tasks-per-child 50 --loglevel INFO -Q dataset,priority_dataset,priority_pipeline,pipeline,mail,ops_trace,app_deletion,plugin,workflow_storage,conversation,workflow,schedule_poller,schedule_executor,triggered_workflow_dispatcher,trigger_refresh_executor,retention --prefetch-multiplier=1" \
      || warn "dify-worker 启动失败"
    start_bg dify-worker-beat "cd '$DIFY_DIR/api' && poetry run celery -A app.celery beat --loglevel INFO" \
      || warn "dify-worker-beat 启动失败"
  fi
else
  warn "缺少 $DIFY_DIR/api/.env"
fi

if ! wait_port 5001 "Dify API" 90; then
  err "Dify API 未就绪，无法启动 plugin-daemon"
  [ -f "$LOG_DIR/dify-api.log" ] && dify_log_tail "$LOG_DIR/dify-api.log" 30
  exit 1
fi

PLUGIN_BIN="$DIFY_DIR/plugin-daemon/bin/dify-plugin-daemon"
if [ ! -x "$PLUGIN_BIN" ] || [ ! -f "$PLUGIN_ENV" ]; then
  err "Dify plugin-daemon 未安装，请执行: sh install/native/retry-install.sh dify"
  exit 1
fi
if ! port_open 5002; then
  start_bg dify-plugin-daemon \
    "set -a; . '$PLUGIN_ENV'; set +a; cd '$DIFY_DIR/plugin-daemon'; exec '$PLUGIN_BIN'" || exit 1
fi
if ! wait_http "http://127.0.0.1:5002/health/check" 45; then
  err "Dify plugin-daemon 未就绪，日志: $LOG_DIR/dify-plugin-daemon.log"
  dify_log_tail "$LOG_DIR/dify-plugin-daemon.log" 40
  exit 1
fi
info "Dify plugin-daemon http://127.0.0.1:5002"

if [ -d "$DIFY_DIR/web" ]; then
  if ! ensure_node_dify; then
    err "Dify Web 需要 Node.js 22+，请执行: sh install/native/retry-install.sh dify"
  else
    if ! dify_web_build_ready "$DIFY_DIR"; then
      if dify_web_node_modules_ready "$DIFY_DIR"; then
        warn "Dify Web 缺少 .next/static，尝试本地补构建"
        if ! (cd "$DIFY_DIR/web" && pnpm build >>"$LOG_DIR/dify-web-build.log" 2>&1); then
          err "Dify Web 本地补构建失败，见 $LOG_DIR/dify-web-build.log"
          dify_log_tail "$LOG_DIR/dify-web-build.log" 20
        fi
      else
        err "Dify Web 缺少 node_modules 与 .next/static，请执行: sh install/native/retry-install.sh dify"
      fi
    fi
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
    DIFY_WEB_HOST="${DIFY_WEB_HOST:-0.0.0.0}"
    DIFY_PUBLIC_HOST="$(resolve_dify_public_host)"
    DIFY_CONSOLE_API_URL="${DIFY_CONSOLE_API_URL:-http://${DIFY_PUBLIC_HOST}:5001}"
    DIFY_APP_API_URL="${DIFY_APP_API_URL:-http://${DIFY_PUBLIC_HOST}:5001}"
    if start_bg dify-web "cd '$DIFY_DIR/web' && DEPLOY_ENV=PRODUCTION EDITION=SELF_HOSTED CONSOLE_API_URL='$DIFY_CONSOLE_API_URL' APP_API_URL='$DIFY_APP_API_URL' MARKETPLACE_API_URL='${MARKETPLACE_API_URL:-https://marketplace.dify.ai}' MARKETPLACE_URL='${MARKETPLACE_URL:-https://marketplace.dify.ai}' NEXT_PUBLIC_API_PREFIX='$DIFY_CONSOLE_API_URL/console/api' NEXT_PUBLIC_PUBLIC_API_PREFIX='$DIFY_APP_API_URL/api' HOSTNAME='$DIFY_WEB_HOST' PORT=3000 pnpm start"; then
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

if [ "$DIFY_WEB_OK" -eq 1 ] && ! wait_port 3000 "Dify Web" 60; then
  warn "Dify Web 进程已启动但 3000 未监听，见 $LOG_DIR/dify-web.log"
  dify_log_tail "$LOG_DIR/dify-web.log" 10
fi
