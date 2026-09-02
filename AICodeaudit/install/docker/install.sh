#!/bin/sh
# AICodeaudit + 官方 Dify 一键安装（macOS / Linux / POSIX sh）
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$INSTALL_DIR/../.." && pwd)"
cd "$ROOT_DIR"

NO_BUILD=0
SKIP_DIFY=0
STANDALONE=0

usage() {
  cat <<'EOF'
用法: ./install.sh 或 ./install/docker/install.sh [选项]

  默认从 GitHub 官方仓库拉取 Dify（版本见 .env 中 DIFY_VERSION，默认 1.11.4）
  安装目录固定为仓库旁的 ../dify，不扫描、不依赖本机其它 Dify 路径。

  --standalone   仅部署 AICodeaudit（不含 Dify，适合小内存服务器，如 2–4GB）
  --no-build     docker compose up -d（不 --build）
  --skip-dify    跳过 Dify 拉取，仍使用完整 compose（需 .env 中有效 DIFY_DOCKER_DIR）
  -h, --help     显示帮助

一条命令（仓库根目录）:
  chmod +x install.sh && ./install.sh

小内存服务器（仅 AICodeaudit，端口 8081）:
  ./install.sh --standalone

日常启动已安装环境请使用 ./start.sh
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --no-build) NO_BUILD=1; shift ;;
    --skip-dify) SKIP_DIFY=1; shift ;;
    --standalone) STANDALONE=1; SKIP_DIFY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 1 ;;
  esac
done

. "$INSTALL_DIR/dify-official.sh"
. "$INSTALL_DIR/compose-common.sh"

if [ "$NO_BUILD" -eq 1 ]; then
  warn "install.sh --no-build 与 ./start.sh 等效，日常启动建议直接使用 ./start.sh"
fi

random_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 24 | tr -d '/+=' | head -c 24
  elif command -v sha256sum >/dev/null 2>&1; then
    date +%s | sha256sum | awk '{print substr($1,1,24)}'
  else
    date +%s | shasum -a 256 2>/dev/null | awk '{print substr($1,1,24)}'
  fi
}

ensure_env_file() {
  if [ -f "$ROOT_DIR/.env" ]; then
    info "已存在 .env"
    return
  fi
  if [ ! -f "$ROOT_DIR/.env.example" ]; then
    error "缺少 .env.example"
    exit 1
  fi
  cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
  info "已从 .env.example 创建 .env"
}

detect_existing_install() {
  mysql_vol="$(docker_named_volume_exists mysql_data || true)"
  neo4j_vol="$(docker_named_volume_exists neo4j_data || true)"
  if [ -n "$mysql_vol" ] || [ -n "$neo4j_vol" ]; then
    info "检测到已有 Docker 数据卷（重复安装模式，数据将保留）"
    if [ -n "$mysql_vol" ]; then
      info "  MySQL 卷: ${mysql_vol}"
    fi
    if [ -n "$neo4j_vol" ]; then
      info "  Neo4j 卷: ${neo4j_vol}"
    fi
    return 0
  fi
  info "首次安装（未发现 mysql_data / neo4j_data 卷）"
}

rotate_default_passwords() {
  mysql_pw="$(read_env_var MYSQL_ROOT_PASSWORD || true)"
  neo4j_pw="$(read_env_var NEO4J_PASSWORD || true)"
  mysql_vol="$(docker_named_volume_exists mysql_data || true)"
  neo4j_vol="$(docker_named_volume_exists neo4j_data || true)"

  if [ "${mysql_pw:-}" = "change_this_password" ]; then
    if [ -n "$mysql_vol" ]; then
      warn "mysql_data 卷已存在，跳过 MYSQL_ROOT_PASSWORD 轮换（请确保 .env 密码与卷内一致）"
    else
      set_env_var MYSQL_ROOT_PASSWORD "$(random_password)"
      info "已生成随机 MYSQL_ROOT_PASSWORD"
    fi
  fi

  if [ "${neo4j_pw:-}" = "change_this_password" ]; then
    if [ -n "$neo4j_vol" ]; then
      warn "neo4j_data 卷已存在，跳过 NEO4J_PASSWORD 轮换（请确保 .env 密码与卷内一致）"
    else
      set_env_var NEO4J_PASSWORD "$(random_password)"
      info "已生成随机 NEO4J_PASSWORD"
    fi
  fi
}

check_install_prerequisites() {
  check_curl
  if [ "$STANDALONE" -eq 1 ]; then
    return 0
  fi
  if [ "$SKIP_DIFY" -eq 0 ]; then
    if ! command -v git >/dev/null 2>&1; then
      error "需要 git 以拉取官方 Dify"
      exit 1
    fi
  fi
}

main() {
  info "AICodeaudit 一键安装"
  info "工作目录: $ROOT_DIR"

  check_docker
  COMPOSE="$(compose_cmd)"
  check_install_prerequisites

  ensure_env_file
  ensure_compose_mode_env
  detect_existing_install
  rotate_default_passwords
  ensure_dify_console_credentials
  ensure_jwt_secret
  ensure_integration_sync_token
  ensure_admin_initial_password
  ensure_license_bootstrap_secret
  sync_vuln_ops_env_from_aicodeaudit

  if [ "$STANDALONE" -eq 1 ]; then
    info "Standalone 模式：仅部署 AICodeaudit（不含 Dify）"
  elif [ "$SKIP_DIFY" -eq 0 ]; then
    ver="$(read_env_var DIFY_VERSION || echo 1.11.4)"
    info "安装官方 Dify（tag ${ver}）-> $(read_env_var DIFY_INSTALL_DIR || echo ../dify)"
    dify_dir="$(ensure_official_dify)" || exit 1
    info "DIFY_DOCKER_DIR=$dify_dir"
  else
    warn "已跳过 Dify 安装（--skip-dify）"
    dify_dir="$(read_env_var DIFY_DOCKER_DIR || true)"
    if [ -z "$dify_dir" ]; then
      error "请先在 .env 配置 DIFY_DOCKER_DIR，或使用 ./install.sh --standalone"
      exit 1
    fi
    validate_dify_docker_dir "$dify_dir" || exit 1
  fi

  app_port_check="$(read_env_var APP_PORT || echo 8081)"
  check_port_available "$app_port_check" "AICodeaudit"
  if ! is_standalone_mode; then
    check_port_available 80 "Dify"
  fi

  info "校验 Compose 配置 ..."
  compose config >/dev/null

  if [ "$NO_BUILD" -eq 0 ]; then
    info "启动容器（首次可能需数分钟）..."
    compose up -d --build
  else
    info "使用 --no-build：不重建镜像，仅启动/更新容器"
    compose up -d
  fi

  wait_dify=1
  if is_standalone_mode; then
    wait_dify=0
  fi
  info "等待服务就绪..."
  wait_for_services "$app_port_check" "$wait_dify"
  initialize_dify_console_account

  compose ps
  print_access_summary "安装完成"
}

main "$@"
