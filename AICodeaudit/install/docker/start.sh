#!/bin/sh
# AICodeaudit 一键启动（macOS / Linux / POSIX sh）；AI 审计为自建 Agent，直连模型供应商
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$INSTALL_DIR/../.." && pwd)"
cd "$ROOT_DIR"

DO_BUILD=0
NO_WAIT=0

usage() {
  cat <<'EOF'
用法: ./start.sh 或 ./install/docker/start.sh [选项]

  启动已安装环境（剖面见 .env COMPOSE_MODE，默认不重建镜像）。

  --build      启动前重建 backend / frontend 镜像
  --no-wait    不等待服务就绪（适合后台快速拉起）
  -h, --help   显示帮助

一条命令（仓库根目录）:
  chmod +x start.sh && ./start.sh

首次部署请先执行 ./install.sh
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --build) DO_BUILD=1; shift ;;
    --no-wait) NO_WAIT=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 1 ;;
  esac
done

. "$INSTALL_DIR/compose-common.sh"

main() {
  info "AICodeaudit 一键启动"
  info "工作目录: $ROOT_DIR"

  check_docker
  COMPOSE="$(compose_cmd)"
  if [ "$NO_WAIT" -eq 0 ]; then
    check_curl
  fi

  validate_compose_env
  ensure_jwt_secret
  ensure_worker_tokens
  ensure_integration_sync_token
  if has_vuln_ops; then
    sync_vuln_ops_env_from_aicodeaudit
  fi
  ensure_admin_initial_password
  ensure_license_bootstrap_secret
  ensure_images_when_no_build

  app_port="$(read_env_var APP_PORT || echo 8081)"
  check_port_available "$app_port" "AICodeaudit"

  info "校验 Compose 配置 ..."
  compose config >/dev/null

  if [ "$DO_BUILD" -eq 1 ]; then
    info "重建 backend / frontend 镜像并启动 ..."
    compose up -d --build
  else
    info "启动容器（不重建镜像）..."
    compose up -d
  fi

  if [ "$NO_WAIT" -eq 0 ]; then
    info "等待服务就绪..."
    wait_for_services "$app_port"
    ensure_vuln_ops_mysql_database
  else
    warn "已跳过就绪等待（--no-wait）"
  fi

  compose ps
  print_access_summary "启动完成"
}

main "$@"
