#!/usr/bin/env sh
# 本地同机开发：启动 AICodeaudit + 漏洞运营四个进程（需先 ./scripts/sync-integration-env.sh）
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AI_DIR="${ROOT}/AICodeaudit"
VO_DIR="${ROOT}/code-audit-report-system"
PID_DIR="${ROOT}/.integrated-dev"
LOG_DIR="${PID_DIR}/logs"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }

mkdir -p "$PID_DIR" "$LOG_DIR"

start_proc() {
  name="$1"
  workdir="$2"
  cmd="$3"
  pidfile="${PID_DIR}/${name}.pid"
  if [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
    warn "${name} 已在运行 (pid $(cat "$pidfile"))"
    return 0
  fi
  info "启动 ${name} ..."
  (
    cd "$workdir"
    # shellcheck disable=SC2086
    nohup sh -c "$cmd" > "${LOG_DIR}/${name}.log" 2>&1 &
    echo $! > "$pidfile"
  )
}

stop_all() {
  for pidfile in "${PID_DIR}"/*.pid; do
    [ -f "$pidfile" ] || continue
    pid="$(cat "$pidfile")"
    name="$(basename "$pidfile" .pid)"
    if kill -0 "$pid" 2>/dev/null; then
      info "停止 ${name} (pid ${pid})"
      kill "$pid" 2>/dev/null || true
    fi
    rm -f "$pidfile"
  done
}

usage() {
  cat <<EOF
用法: ./scripts/dev-integrated.sh [start|stop|status|logs]

  start   启动四个服务（默认）
  stop    停止由本脚本启动的进程
  status  查看进程状态
  logs    打印日志路径

访问:
  AICodeaudit 主系统  http://localhost:5173
  漏洞运营嵌入入口    http://localhost:5173/vuln-ops/dashboard
  漏洞运营独立前端    http://localhost:3000 （调试子系统 UI）

前置: ./scripts/sync-integration-env.sh
EOF
}

status_all() {
  for name in aicodeaudit-backend aicodeaudit-frontend vulnops-backend vulnops-frontend; do
    pidfile="${PID_DIR}/${name}.pid"
    if [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
      echo "  ${name}: running (pid $(cat "$pidfile"))"
    else
      echo "  ${name}: stopped"
    fi
  done
  echo "  日志目录: ${LOG_DIR}"
}

cmd="${1:-start}"

case "$cmd" in
  stop)
    stop_all
    ;;
  status)
    status_all
    ;;
  logs)
    echo "日志目录: ${LOG_DIR}"
    ls -la "$LOG_DIR" 2>/dev/null || true
    ;;
  start|-h|--help|help)
    if [ "$cmd" = "-h" ] || [ "$cmd" = "--help" ] || [ "$cmd" = "help" ]; then
      usage
      exit 0
    fi
    if [ ! -f "${AI_DIR}/.env" ] || [ ! -f "${VO_DIR}/.env" ]; then
      warn "未找到 .env，先执行 ./scripts/sync-integration-env.sh"
      exit 1
    fi
    # 加载 AICodeaudit 集成相关环境变量
    set -a
    # shellcheck disable=SC1091
    . "${AI_DIR}/.env" 2>/dev/null || true
    set +a

    start_proc aicodeaudit-backend "${AI_DIR}/backend" "mvn -q spring-boot:run"
    start_proc vulnops-backend "${VO_DIR}/backend-java" "mvn -q spring-boot:run"
    start_proc vulnops-frontend "${VO_DIR}/frontend" "npm run dev"
    start_proc aicodeaudit-frontend "${AI_DIR}/frontend" "npm run dev"

    info "服务启动中，首次编译可能需要数分钟。"
    echo ""
    status_all
    echo ""
    echo "  主系统: http://localhost:5173"
    echo "  漏洞运营（嵌入）: http://localhost:5173/vuln-ops/dashboard"
    ;;
  *)
    echo "未知命令: $cmd" >&2
    usage
    exit 1
    ;;
esac
