#!/usr/bin/env bash
# 本地开发：统一管理代码审计 + 漏洞运营（前后端共 4 个进程）
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AI_DIR="${ROOT}/AICodeaudit"
VO_DIR="${ROOT}/code-audit-report-system"
RUN_DIR="${ROOT}/.integrated-dev"
LOG_DIR="${RUN_DIR}/logs"

AUDIT_BACKEND_DIR="${AI_DIR}/backend"
VULN_BACKEND_DIR="${VO_DIR}/backend-java"
AUDIT_FRONTEND_DIR="${AI_DIR}/frontend"
VULN_FRONTEND_DIR="${VO_DIR}/frontend"

AUDIT_BACKEND_PORT=8082
VULN_BACKEND_PORT=8881
AUDIT_FRONTEND_PORT=5173
VULN_FRONTEND_PORT=3000

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; }

usage() {
  cat <<EOF
用法: ./scripts/dev-integrated.sh <命令> [范围]

命令:
  start     启动服务（默认）
  stop      停止服务
  restart   重启服务
  status    查看状态
  logs      显示日志目录

范围（可选，默认 all）:
  all         四个进程：两个后端 + 两个前端
  frontends   仅两个前端
  backends    仅两个后端

访问地址:
  代码审计系统        http://127.0.0.1:${AUDIT_FRONTEND_PORT}/
  漏洞管理平台        http://localhost:${VULN_FRONTEND_PORT}/
  漏洞运营（嵌入）    http://127.0.0.1:${AUDIT_FRONTEND_PORT}/vuln-ops/dashboard

后端端口:
  代码审计后端        ${AUDIT_BACKEND_PORT}
  漏洞运营后端        ${VULN_BACKEND_PORT}

日志目录: ${LOG_DIR}

说明:
  - 启动 backends 或 all 前，建议先执行 ./scripts/sync-integration-env.sh
  - 启动代码审计后端前会先打包 M0 聚合根（backend-common / scan-orch / backend）
  - 仅前端时可用: ./scripts/dev-integrated.sh start frontends
  - 前端使用 vite 直接启动，比 npm run dev 更稳定
  - 完整 worker 栈（含 java / scan-orch）请用: AICodeaudit/scripts/start-backend-dev.sh
EOF
}

mkdir -p "$RUN_DIR" "$LOG_DIR"

port_pids() {
  lsof -tiTCP:"$1" -sTCP:LISTEN 2>/dev/null || true
}

is_running() {
  [ -f "$1" ] && kill -0 "$(cat "$1")" 2>/dev/null
}

stop_port() {
  port="$1"
  pids="$(port_pids "$port")"
  if [ -n "$pids" ]; then
    info "释放端口 ${port} (pid: ${pids//$'\n'/ })"
    kill $pids 2>/dev/null || true
    sleep 1
    kill -9 $pids 2>/dev/null || true
  fi
}

stop_one() {
  name="$1"
  port="${2:-}"
  pidfile="${RUN_DIR}/${name}.pid"

  if is_running "$pidfile"; then
    pid="$(cat "$pidfile")"
    info "停止 ${name} (pid ${pid})"
    kill "$pid" 2>/dev/null || true
    sleep 1
    kill -9 "$pid" 2>/dev/null || true
  fi
  rm -f "$pidfile"
  if [ -n "$port" ]; then
    stop_port "$port"
  fi
}

ensure_node_deps() {
  dir="$1"
  name="$2"
  if [ ! -d "${dir}/node_modules" ]; then
    info "${name} 依赖未安装，正在 npm install ..."
    (cd "$dir" && npm install)
  fi
}

wait_http() {
  port="$1"
  for _ in $(seq 1 30); do
    if curl -s -o /dev/null --connect-timeout 1 "http://127.0.0.1:${port}/"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

start_backend() {
  name="$1"
  dir="$2"
  port="$3"
  cmd="$4"
  pidfile="${RUN_DIR}/${name}.pid"
  logfile="${LOG_DIR}/${name}.log"

  if is_running "$pidfile"; then
    warn "${name} 已在运行 (pid $(cat "$pidfile"))"
    return 0
  fi

  existing="$(port_pids "$port")"
  if [ -n "$existing" ]; then
    warn "端口 ${port} 已被占用，跳过启动 ${name}"
    return 0
  fi

  info "启动 ${name} (port ${port}) ..."
  (
    cd "$dir"
    nohup sh -c "$cmd" > "$logfile" 2>&1 &
    echo $! > "$pidfile"
  )
  info "${name} 已在后台启动，日志: ${logfile}"
}

start_frontend() {
  name="$1"
  dir="$2"
  port="$3"
  vite_args="$4"
  pidfile="${RUN_DIR}/${name}.pid"
  logfile="${LOG_DIR}/${name}.log"

  if is_running "$pidfile"; then
    warn "${name} 已在运行 (pid $(cat "$pidfile"))"
    return 0
  fi

  existing="$(port_pids "$port")"
  if [ -n "$existing" ]; then
    warn "端口 ${port} 已被占用 (pid: ${existing//$'\n'/ })，尝试释放 ..."
    stop_port "$port"
  fi

  ensure_node_deps "$dir" "$name"
  if [ ! -x "${dir}/node_modules/.bin/vite" ]; then
    err "${name} 缺少 vite，请先在 ${dir} 执行 npm install"
    return 1
  fi

  info "启动 ${name} (port ${port}) ..."
  (
    cd "$dir"
    nohup ./node_modules/.bin/vite ${vite_args} > "$logfile" 2>&1 &
    echo $! > "$pidfile"
  )

  if wait_http "$port"; then
    info "${name} 已就绪 -> http://127.0.0.1:${port}/"
  else
    warn "${name} 启动超时，请查看日志: ${logfile}"
    tail -n 20 "$logfile" 2>/dev/null || true
    return 1
  fi
}

load_env_if_needed() {
  if [ ! -f "${AI_DIR}/.env" ] || [ ! -f "${VO_DIR}/.env" ]; then
    warn "未找到 .env，后端可能启动失败。建议先执行: ./scripts/sync-integration-env.sh"
    return 0
  fi
  set -a
  # shellcheck disable=SC1091
  . "${AI_DIR}/.env" 2>/dev/null || true
  set +a
}

package_aicodeaudit() {
  local pack_script="${AI_DIR}/scripts/start-backend-dev.sh"
  if [ ! -x "$pack_script" ]; then
    warn "未找到 $pack_script，跳过代码审计后端打包"
    return 0
  fi
  info "打包代码审计 M0 聚合根（backend-common / scan-orch / backend）..."
  "$pack_script" package
}

start_backends() {
  load_env_if_needed
  if [ "${SKIP_PACKAGE:-0}" != "1" ]; then
    package_aicodeaudit
  else
    warn "已跳过代码审计后端打包（SKIP_PACKAGE=1）"
  fi
  start_backend "aicodeaudit-backend" "$AUDIT_BACKEND_DIR" "$AUDIT_BACKEND_PORT" "mvn -q -DskipTests spring-boot:run"
  start_backend "vulnops-backend" "$VULN_BACKEND_DIR" "$VULN_BACKEND_PORT" "mvn -q -DskipTests spring-boot:run"
}

start_frontends() {
  start_frontend "aicodeaudit-frontend" "$AUDIT_FRONTEND_DIR" "$AUDIT_FRONTEND_PORT" "--host 127.0.0.1 --port ${AUDIT_FRONTEND_PORT}"
  start_frontend "vulnops-frontend" "$VULN_FRONTEND_DIR" "$VULN_FRONTEND_PORT" "--host :: --port ${VULN_FRONTEND_PORT}"
}

start_all() {
  start_backends
  start_frontends
  echo ""
  status_all
  echo ""
  echo "  代码审计: http://127.0.0.1:${AUDIT_FRONTEND_PORT}/"
  echo "  漏洞管理: http://localhost:${VULN_FRONTEND_PORT}/"
  echo "  漏洞嵌入: http://127.0.0.1:${AUDIT_FRONTEND_PORT}/vuln-ops/dashboard"
}

stop_backends() {
  stop_one "aicodeaudit-backend" "$AUDIT_BACKEND_PORT"
  stop_one "vulnops-backend" "$VULN_BACKEND_PORT"
}

stop_frontends() {
  stop_one "aicodeaudit-frontend" "$AUDIT_FRONTEND_PORT"
  stop_one "vulnops-frontend" "$VULN_FRONTEND_PORT"
}

stop_all() {
  stop_frontends
  stop_backends
  info "服务已停止"
}

status_one() {
  name="$1"
  port="${2:-}"
  pidfile="${RUN_DIR}/${name}.pid"
  if is_running "$pidfile"; then
    if [ -n "$port" ]; then
      code="$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 2 "http://127.0.0.1:${port}/" 2>/dev/null || echo down)"
      echo "  ${name}: running (pid $(cat "$pidfile"), http=${code})"
    else
      echo "  ${name}: running (pid $(cat "$pidfile"))"
    fi
  else
    echo "  ${name}: stopped"
  fi
}

status_all() {
  echo "服务状态:"
  status_one "aicodeaudit-backend" "$AUDIT_BACKEND_PORT"
  status_one "vulnops-backend" "$VULN_BACKEND_PORT"
  status_one "aicodeaudit-frontend" "$AUDIT_FRONTEND_PORT"
  status_one "vulnops-frontend" "$VULN_FRONTEND_PORT"
  echo "  日志: ${LOG_DIR}"
}

cmd="${1:-start}"
scope="${2:-all}"

case "$cmd" in
  start)
    case "$scope" in
      all) start_all ;;
      frontends) start_frontends; echo ""; status_all ;;
      backends) start_backends; echo ""; status_all ;;
      *) err "未知范围: $scope"; usage; exit 1 ;;
    esac
    ;;
  stop)
    case "$scope" in
      all) stop_all ;;
      frontends) stop_frontends; info "前端已停止" ;;
      backends) stop_backends; info "后端已停止" ;;
      *) err "未知范围: $scope"; usage; exit 1 ;;
    esac
    ;;
  restart)
    case "$scope" in
      all) stop_all; start_all ;;
      frontends) stop_frontends; start_frontends; echo ""; status_all ;;
      backends) stop_backends; start_backends; echo ""; status_all ;;
      *) err "未知范围: $scope"; usage; exit 1 ;;
    esac
    ;;
  status)
    status_all
    ;;
  logs)
    echo "日志目录: ${LOG_DIR}"
    ls -la "$LOG_DIR" 2>/dev/null || true
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    err "未知命令: $cmd"
    usage
    exit 1
    ;;
esac
