#!/bin/sh
# AICodeaudit + Dify 状态查看（macOS / Linux / POSIX sh）
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$INSTALL_DIR/../.." && pwd)"
cd "$ROOT_DIR"

usage() {
  cat <<'EOF'
用法: ./status.sh 或 ./install/docker/status.sh

  查看容器运行状态，并探测 AICodeaudit / Dify HTTP 是否可访问。

一条命令（仓库根目录）:
  ./status.sh
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 1 ;;
  esac
done

. "$INSTALL_DIR/dify-official.sh"
. "$INSTALL_DIR/compose-common.sh"

main() {
  info "AICodeaudit 服务状态"
  info "工作目录: $ROOT_DIR"

  init_compose

  if [ ! -f "$ROOT_DIR/.env" ]; then
    warn "未找到 .env，可能尚未安装（请先 ./install.sh）"
  fi

  echo ""
  compose ps
  print_service_status
}

main "$@"
