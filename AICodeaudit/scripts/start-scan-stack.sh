#!/usr/bin/env bash
# 一键打包并启动：Java 后端 + 多语言扫描引擎 Agent
#
# 默认行为（无参数）：
#   1) mvn install M0 聚合根（backend-common / backend-scan-orch / backend / …）
#   2) 预编译 go-analysis-worker
#   3) 打包 java-analysis-worker
#   4) composer install php-analysis-worker
#   5) 启动 go(:18085) + java(:18083) Agent + scan-orch(:8090)，并启动 backend(:8082)，打开对应 worker 开关
#
# 用法:
#   ./scripts/start-scan-stack.sh                 # 一键打包 + 全量启动（backend + scan-orch + go/java/php）
#   ./scripts/start-scan-stack.sh start           # 同上
#   ./scripts/start-scan-stack.sh start --skip-package
#   ./scripts/start-scan-stack.sh package         # 仅打包（含 go/java/php）
#   ./scripts/start-scan-stack.sh stop
#   ./scripts/start-scan-stack.sh restart         # 重启：重新打包并启动全部（backend + scan-orch + go/java/php）
#   ./scripts/start-scan-stack.sh status
#   ./scripts/start-scan-stack.sh logs [server|go|java|scan-orch|package]
#
# 环境变量（可选，透传给 start-backend-dev.sh）:
#   BACKEND_JAVA_HOME / JAVA_WORKER_JAVA_HOME
#   BACKEND_PORT / GO_WORKER_PORT / JAVA_WORKER_PORT / SCAN_ORCH_PORT
#   SKIP_PACKAGE=1 / SKIP_GO_WORKER=1 / WITH_SCAN_ORCH=1
#
# 日志与 PID: AICodeaudit/.dev-run/{logs,pids}/

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEV_SH="${ROOT_DIR}/start-backend-dev.sh"

if [[ ! -x "$DEV_SH" ]]; then
  if [[ -f "$DEV_SH" ]]; then
    chmod +x "$DEV_SH"
  else
    printf '\033[1;31m[ERR ]\033[0m 缺少依赖脚本: %s\n' "$DEV_SH" >&2
    exit 1
  fi
fi

usage() {
  sed -n '2,28p' "$0" | sed -E 's/^# ?//'
}

cmd="${1:-start}"
shift || true

case "$cmd" in
  -h|--help|help)
    usage
    exit 0
    ;;
  start|restart)
    # 一键默认全量：backend + go/java agent + php 准备
    exec "$DEV_SH" "$cmd" --all "$@"
    ;;
  package|pack|build)
    exec "$DEV_SH" package --all "$@"
    ;;
  stop|status)
    exec "$DEV_SH" "$cmd" "$@"
    ;;
  logs|log|tail)
    exec "$DEV_SH" logs "$@"
    ;;
  *)
    # 未知子命令时当作 start 的额外参数（兼容: ./start-scan-stack.sh --skip-package）
    exec "$DEV_SH" start --all "$cmd" "$@"
    ;;
esac
