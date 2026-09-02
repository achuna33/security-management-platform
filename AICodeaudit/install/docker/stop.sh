#!/bin/sh
# AICodeaudit + Dify 一键停止（macOS / Linux / POSIX sh）
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$INSTALL_DIR/../.." && pwd)"
cd "$ROOT_DIR"

REMOVE_VOLUMES=0

usage() {
  cat <<'EOF'
用法: ./stop.sh 或 ./install/docker/stop.sh [选项]

  停止 AICodeaudit + Dify 容器（默认保留数据卷）。

  --volumes, -v  同时删除 mysql / neo4j / uploads 等数据卷（不可恢复）
  -h, --help     显示帮助

一条命令（仓库根目录）:
  ./stop.sh
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --volumes|-v) REMOVE_VOLUMES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 1 ;;
  esac
done

. "$INSTALL_DIR/dify-official.sh"
. "$INSTALL_DIR/compose-common.sh"

main() {
  info "AICodeaudit 一键停止"
  info "工作目录: $ROOT_DIR"

  init_compose

  if [ ! -f "$ROOT_DIR/.env" ]; then
    warn "未找到 .env，仍将尝试 docker compose down"
  fi

  if [ "$REMOVE_VOLUMES" -eq 1 ]; then
    warn "将删除数据卷（mysql_data / neo4j_data / uploads_data 等），此操作不可恢复"
    compose down -v
    info "容器已停止，数据卷已删除"
  else
    compose down
    info "容器已停止（数据卷已保留，下次 ./start.sh 可恢复数据）"
  fi

  compose ps 2>/dev/null || true
}

main "$@"
