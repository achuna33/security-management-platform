#!/bin/sh
# 启动 Dify 裸机进程（API / Worker / Web）
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$INSTALL_DIR/paths.sh"
. "$INSTALL_DIR/os-detect.sh"
. "$INSTALL_DIR/lib/services.sh"

detect_install_layout

. "$INSTALL_DIR/lib/offline-packages.sh"
. "$INSTALL_DIR/lib/postgresql-rootfs.sh"
. "$INSTALL_DIR/lib/dify-public-host.sh"

PID_DIR="$INSTALL_DIR/.pids"
LOG_DIR="$INSTALL_DIR/.logs"
DIFY_ENV="$INSTALL_DIR/.dify-install.env"
PLUGIN_ENV="$INSTALL_DIR/.dify-plugin-daemon.env"
SANDBOX_ENV="$INSTALL_DIR/.dify-sandbox.env"

[ -f "$DIFY_ENV" ] && . "$DIFY_ENV"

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
  dify_resolve_public_host
}

dify_env_value() {
  _key="$1"
  _file="$DIFY_DIR/api/.env"
  [ -f "$_file" ] || return 1
  grep "^${_key}=" "$_file" 2>/dev/null | tail -n1 | cut -d= -f2- | tr -d '\r' \
    | sed 's/[[:space:]]+#.*$//' | sed "s/^['\"]//;s/['\"]$//"
}

json_escape_value() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

initialize_dify_console_account() {
  _email="${DIFY_EMAIL:-}"
  _password="${DIFY_PASSWORD:-}"
  _name="${DIFY_CONSOLE_NAME:-AICodeauditAdmin}"
  [ -n "$_email" ] && [ -n "$_password" ] || {
    warn "未配置 DIFY_EMAIL / DIFY_PASSWORD，跳过 Dify Console 首次账号初始化"
    return 0
  }
  if ! command -v curl >/dev/null 2>&1; then
    warn "缺少 curl，跳过 Dify Console 首次账号初始化"
    return 0
  fi

  _base="http://127.0.0.1:5001"
  _cookie="$LOG_DIR/dify-setup.cookies"
  _status=""
  _i=0
  while [ "$_i" -lt 30 ]; do
    _status="$(curl -fsS -b "$_cookie" -c "$_cookie" --connect-timeout 3 --max-time 8 \
      "$_base/console/api/setup" 2>/dev/null || true)"
    if printf '%s' "$_status" | grep -q '"step"'; then
      break
    fi
    _i=$((_i + 1))
    sleep 2
  done

  if printf '%s' "$_status" | grep -q '"finished"'; then
    info "Dify Console 已初始化，跳过账号 setup"
    return 0
  fi
  if ! printf '%s' "$_status" | grep -q '"not_started"'; then
    warn "无法确认 Dify setup 状态，跳过自动初始化"
    return 0
  fi

  _init_password="${DIFY_INIT_PASSWORD:-$(dify_env_value INIT_PASSWORD || true)}"
  if [ -n "$_init_password" ]; then
    _init_payload="{\"password\":\"$(json_escape_value "$_init_password")\"}"
    if ! curl -fsS -b "$_cookie" -c "$_cookie" --connect-timeout 3 --max-time 10 \
      -H 'Content-Type: application/json' \
      -d "$_init_payload" "$_base/console/api/init" >/dev/null 2>&1; then
      warn "Dify INIT_PASSWORD 校验失败，跳过 Console 自动初始化"
      return 0
    fi
  fi

  _payload="{\"email\":\"$(json_escape_value "$_email")\",\"name\":\"$(json_escape_value "$_name")\",\"password\":\"$(json_escape_value "$_password")\",\"language\":\"zh-Hans\"}"
  _code="$(curl -sS -o "$LOG_DIR/dify-setup.response" -w '%{http_code}' \
    -b "$_cookie" -c "$_cookie" --connect-timeout 3 --max-time 20 \
    -H 'Content-Type: application/json' \
    -d "$_payload" "$_base/console/api/setup" 2>/dev/null || echo 000)"
  case "$_code" in
    200|201)
      info "Dify Console 首次账号已初始化: $_email"
      ;;
    400|409)
      warn "Dify Console 可能已初始化，跳过 setup（HTTP $_code）"
      ;;
    *)
      warn "Dify Console 自动初始化失败（HTTP $_code），请查看 $LOG_DIR/dify-setup.response"
      ;;
  esac
}

mkdir -p "$PID_DIR" "$LOG_DIR"
DIFY_DIR="$(read_dify_dir)"
SANDBOX_BIN="$DIFY_DIR/sandbox/dify-sandbox"
ROOTFS_MODE="${DIFY_ROOTFS_MODE:-0}"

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
  _require_port="${3:-}"
  if [ -f "$PID_DIR/${_name}.pid" ] && kill -0 "$(cat "$PID_DIR/${_name}.pid")" 2>/dev/null; then
    if [ -n "$_require_port" ] && ! port_open "$_require_port"; then
      warn "$_name pid 仍在但端口 $_require_port 未监听，重启"
      kill "$(cat "$PID_DIR/${_name}.pid")" 2>/dev/null || true
      sleep 1
    else
      info "$_name 已在运行"
      return 0
    fi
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
  if start_postgresql_rootfs 2>/dev/null; then
    info "PostgreSQL 15 rootfs 5432 OK"
  else
    warn "PostgreSQL 未监听 5432"
  fi
fi
if port_open 6379; then
  info "Redis 6379 OK"
else
  warn "Redis 未监听 6379"
fi

if systemctl_available; then
  run_privileged systemctl start postgresql redis squid weaviate 2>/dev/null || true
fi
# 无 systemd / shim 失败时兜底拉起 Weaviate
if ! wait_http "http://127.0.0.1:8080/v1/meta" 3; then
  if [ -x /opt/weaviate/weaviate ] && [ -f /etc/weaviate/aicodeaudit.env ]; then
    run_privileged sh -c '
      set -a
      . /etc/weaviate/aicodeaudit.env
      set +a
      nohup /opt/weaviate/weaviate --host 0.0.0.0 --port 8080 --scheme http \
        >/var/log/weaviate.log 2>&1 &
    ' || true
    sleep 2
  fi
fi
if ! port_open 3128; then
  err "Squid SSRF Proxy 未监听 3128"
  exit 1
fi
# Weaviate：ready 在单节点/容器下可能长期 503，/v1/meta 200 即可用
if ! wait_http "http://127.0.0.1:8080/v1/.well-known/ready" 15; then
  if ! wait_http "http://127.0.0.1:8080/v1/meta" 30; then
    err "Weaviate 未就绪（ready 与 /v1/meta 均失败）"
    exit 1
  fi
  warn "Weaviate ready 未返回 200，但 /v1/meta 可用，继续启动"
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

if [ "$ROOTFS_MODE" = "1" ]; then
  DIFY_API_ROOTFS="$DIFY_DIR/rootfs/api"
  DIFY_WEB_ROOTFS="$DIFY_DIR/rootfs/web"
  DIFY_PLUGIN_ROOTFS="$DIFY_DIR/rootfs/plugin-daemon"
  if [ ! -d "$DIFY_API_ROOTFS" ] || [ ! -d "$DIFY_WEB_ROOTFS" ] || [ ! -d "$DIFY_PLUGIN_ROOTFS" ]; then
    err "Dify rootfs 目录不完整，请重新打包离线资源"
    exit 1
  fi
  if ! start_bg dify-api "sh '$INSTALL_DIR/lib/dify-rootfs-runner.sh' '$DIFY_API_ROOTFS' '$DIFY_DIR/api/.env' '/app/api' /bin/bash /entrypoint.sh" 5001; then
    exit 1
  fi
  if ! wait_port 5001 "Dify API" 90; then
    err "Dify API 未就绪，无法启动 plugin-daemon"
    [ -f "$LOG_DIR/dify-api.log" ] && dify_log_tail "$LOG_DIR/dify-api.log" 30
    exit 1
  fi
  if ! start_bg dify-worker "sh '$INSTALL_DIR/lib/dify-rootfs-runner.sh' '$DIFY_API_ROOTFS' '$DIFY_DIR/api/.env' '/app/api' /usr/bin/env MODE=worker /bin/bash /entrypoint.sh"; then
    warn "dify-worker 启动失败"
  fi
  if ! start_bg dify-worker-beat "sh '$INSTALL_DIR/lib/dify-rootfs-runner.sh' '$DIFY_API_ROOTFS' '$DIFY_DIR/api/.env' '/app/api' /usr/bin/env MODE=beat /bin/bash /entrypoint.sh"; then
    warn "dify-worker-beat 启动失败"
  fi
elif [ -f "$DIFY_DIR/api/.env" ]; then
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

initialize_dify_console_account

if [ "$ROOTFS_MODE" = "1" ]; then
  if [ ! -f "$PLUGIN_ENV" ]; then
    err "Dify plugin-daemon 环境文件缺失"
    exit 1
  fi
  if ! port_open 5002; then
    start_bg dify-plugin-daemon \
      "sh '$INSTALL_DIR/lib/dify-rootfs-runner.sh' '$DIFY_DIR/rootfs/plugin-daemon' '$PLUGIN_ENV' '/app' /bin/bash -c 'exec /app/main'" \
      5002 || exit 1
  fi
  if ! wait_http "http://127.0.0.1:5002/health/check" 45; then
    err "Dify plugin-daemon 未就绪，日志: $LOG_DIR/dify-plugin-daemon.log"
    dify_log_tail "$LOG_DIR/dify-plugin-daemon.log" 40
    exit 1
  fi
  info "Dify plugin-daemon http://127.0.0.1:5002"
else
  PLUGIN_BIN="$DIFY_DIR/plugin-daemon/bin/dify-plugin-daemon"
  if [ ! -x "$PLUGIN_BIN" ] || [ ! -f "$PLUGIN_ENV" ]; then
    err "Dify plugin-daemon 未安装，请执行: sh install/native/retry-install.sh dify"
    exit 1
  fi
  if ! port_open 5002; then
    start_bg dify-plugin-daemon \
      "set -a; . '$PLUGIN_ENV'; set +a; cd '$DIFY_DIR/plugin-daemon'; exec '$PLUGIN_BIN'" \
      5002 || exit 1
  fi
  if ! wait_http "http://127.0.0.1:5002/health/check" 45; then
    err "Dify plugin-daemon 未就绪，日志: $LOG_DIR/dify-plugin-daemon.log"
    dify_log_tail "$LOG_DIR/dify-plugin-daemon.log" 40
    exit 1
  fi
  info "Dify plugin-daemon http://127.0.0.1:5002"
fi

if [ -d "$DIFY_DIR/web" ]; then
  if [ "$ROOTFS_MODE" = "1" ]; then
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
    _dify_api_port="${DIFY_PUBLIC_API_PORT:-5001}"
    # 优先：环境变量 > api/.env > 由公网主机拼装（避免浏览器落到 127.0.0.1:5001）
    [ -n "${DIFY_CONSOLE_API_URL:-}" ] || DIFY_CONSOLE_API_URL="$(dify_env_value CONSOLE_API_URL || true)"
    [ -n "${DIFY_APP_API_URL:-}" ] || DIFY_APP_API_URL="$(dify_env_value APP_API_URL || true)"
    DIFY_CONSOLE_API_URL="${DIFY_CONSOLE_API_URL:-http://${DIFY_PUBLIC_HOST}:${_dify_api_port}}"
    DIFY_APP_API_URL="${DIFY_APP_API_URL:-http://${DIFY_PUBLIC_HOST}:${_dify_api_port}}"
    info "Dify Web 浏览器 API: CONSOLE_API_URL=${DIFY_CONSOLE_API_URL}"
    _marketplace_api_url="${MARKETPLACE_API_URL:-http://127.0.0.1:5001}"
    _marketplace_url="${MARKETPLACE_URL:-http://127.0.0.1:5001}"
    if start_bg dify-web "sh '$INSTALL_DIR/lib/dify-rootfs-runner.sh' '$DIFY_DIR/rootfs/web' '$DIFY_DIR/api/.env' '/app/web' /usr/bin/env DEPLOY_ENV=PRODUCTION EDITION=SELF_HOSTED CONSOLE_API_URL='$DIFY_CONSOLE_API_URL' APP_API_URL='$DIFY_APP_API_URL' MARKETPLACE_API_URL='$_marketplace_api_url' MARKETPLACE_URL='$_marketplace_url' HOSTNAME='$DIFY_WEB_HOST' PORT=3000 PM2_INSTANCES='${PM2_INSTANCES:-1}' /bin/sh ./entrypoint.sh" 3000; then
      DIFY_WEB_OK=1
    fi
  else
    if ! ensure_node_runtime; then
      err "Dify Web 预构建产物需要 Node.js 运行时，请执行: sh install/native/retry-install.sh runtime"
    else
      if ! dify_web_build_ready "$DIFY_DIR"; then
        if aicodeaudit_offline_install; then
          err "完全离线模式不在目标机编译 Dify Web；离线包必须包含 .next/static 与 web/server.js"
        elif dify_web_node_modules_ready "$DIFY_DIR"; then
          ensure_node_dify || {
            err "Dify Web 本地构建需要 Node.js 22+ 与 pnpm"
            exit 1
          }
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
      _dify_api_port="${DIFY_PUBLIC_API_PORT:-5001}"
      [ -n "${DIFY_CONSOLE_API_URL:-}" ] || DIFY_CONSOLE_API_URL="$(dify_env_value CONSOLE_API_URL || true)"
      [ -n "${DIFY_APP_API_URL:-}" ] || DIFY_APP_API_URL="$(dify_env_value APP_API_URL || true)"
      DIFY_CONSOLE_API_URL="${DIFY_CONSOLE_API_URL:-http://${DIFY_PUBLIC_HOST}:${_dify_api_port}}"
      DIFY_APP_API_URL="${DIFY_APP_API_URL:-http://${DIFY_PUBLIC_HOST}:${_dify_api_port}}"
      info "Dify Web 浏览器 API: CONSOLE_API_URL=${DIFY_CONSOLE_API_URL}"
      _marketplace_api_url="${MARKETPLACE_API_URL:-http://127.0.0.1:5001}"
      _marketplace_url="${MARKETPLACE_URL:-http://127.0.0.1:5001}"
      if start_bg dify-web "cd '$DIFY_DIR/web' && DEPLOY_ENV=PRODUCTION EDITION=SELF_HOSTED CONSOLE_API_URL='$DIFY_CONSOLE_API_URL' APP_API_URL='$DIFY_APP_API_URL' MARKETPLACE_API_URL='$_marketplace_api_url' MARKETPLACE_URL='$_marketplace_url' NEXT_PUBLIC_API_PREFIX='$DIFY_CONSOLE_API_URL/console/api' NEXT_PUBLIC_PUBLIC_API_PREFIX='$DIFY_APP_API_URL/api' NEXT_PUBLIC_MARKETPLACE_API_PREFIX='$_marketplace_api_url/api/v1' NEXT_PUBLIC_MARKETPLACE_URL_PREFIX='$_marketplace_url' HOSTNAME='$DIFY_WEB_HOST' PORT=3000 exec node ./server.js"; then
        DIFY_WEB_OK=1
      fi
    fi
  fi
fi

if wait_port 5001 "Dify API" 90; then
  info "Dify API http://127.0.0.1:5001"
else
  err "Dify API 未就绪"
  if [ -f "$LOG_DIR/dify-api.log" ]; then
    warn "dify-api.log 末尾:"
    dify_log_tail "$LOG_DIR/dify-api.log" 20
  fi
  exit 1
fi

if [ "$DIFY_WEB_OK" -ne 1 ]; then
  err "Dify Web 启动失败"
  exit 1
fi
if ! wait_port 3000 "Dify Web" 60; then
  err "Dify Web 进程已启动但 3000 未监听，见 $LOG_DIR/dify-web.log"
  dify_log_tail "$LOG_DIR/dify-web.log" 10
  exit 1
fi
info "Dify Web http://127.0.0.1:3000"
