#!/bin/sh
# AICodeaudit 一键安装（macOS / Linux / POSIX sh）；AI 审计为自建 Agent，直连模型供应商
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$INSTALL_DIR/../.." && pwd)"
cd "$ROOT_DIR"

NO_BUILD=0
STANDALONE=0
INSTALL_PROFILE=""

usage() {
  cat <<'EOF'
用法: ./install.sh 或 ./install/docker/install.sh [选项]

  --profile MODE  部署剖面（写入 .env COMPOSE_MODE）：
                    core        仅代码审计
                    full        同 core（兼容旧名）
                    standalone  代码审计 + 漏洞运营（别名 platform）
                    full-stack  代码审计 + 漏洞运营
  --standalone    同 --profile standalone（兼容旧参数）
  --no-build      docker compose up -d（不 --build）
  -h, --help      显示帮助

可选能力叠加写入 .env：
  COMPOSE_OVERLAYS=redis,php-deep,node-deep,csharp-deep,python-deep,cpp-deep,java-deep,codeql

一条命令（仓库根目录）:
  chmod +x install.sh && ./install.sh

仅代码审计:
  ./install.sh --profile core

小内存 / 含漏洞运营:
  ./install.sh --standalone

日常启动已安装环境请使用 ./start.sh
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --no-build) NO_BUILD=1; shift ;;
    --skip-dify) printf '\033[1;33m[WARN]\033[0m %s\n' "--skip-dify 已废弃（Dify 已拆除），参数将被忽略"; shift ;;
    --standalone) STANDALONE=1; shift ;;
    --profile)
      if [ -z "${2:-}" ]; then
        echo "未知参数: --profile 需要参数" >&2
        usage
        exit 1
      fi
      INSTALL_PROFILE="$2"
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 1 ;;
  esac
done

. "$INSTALL_DIR/compose-common.sh"

if [ -n "$INSTALL_PROFILE" ]; then
  case "$(normalize_compose_mode "$INSTALL_PROFILE")" in
    standalone) STANDALONE=1 ;;
    core|full|full-stack) ;;
    *)
      error "未知 --profile ${INSTALL_PROFILE}"
      exit 1
      ;;
  esac
fi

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

  hb_token="$(read_env_var ENGINE_HEARTBEAT_TOKEN || true)"
  if [ -z "${hb_token:-}" ]; then
    set_env_var ENGINE_HEARTBEAT_TOKEN "$(random_password)"
    info "已生成随机 ENGINE_HEARTBEAT_TOKEN"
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
  ensure_jwt_secret
  ensure_worker_tokens
  ensure_integration_sync_token
  ensure_admin_initial_password
  ensure_license_bootstrap_secret
  if has_vuln_ops; then
    sync_vuln_ops_env_from_aicodeaudit
  fi

  info "剖面 ${COMPOSE_MODE}：AI 审计走自建 Agent（直连模型供应商）"

  app_port_check="$(read_env_var APP_PORT || echo 8081)"
  check_port_available "$app_port_check" "AICodeaudit"

  info "校验 Compose 配置 ..."
  compose config >/dev/null

  if [ "$NO_BUILD" -eq 0 ]; then
    info "启动容器（首次可能需数分钟）..."
    compose up -d --build
  else
    info "使用 --no-build：不重建镜像，仅启动/更新容器"
    compose up -d
  fi

  info "等待服务就绪..."
  wait_for_services "$app_port_check"

  compose ps
  print_access_summary "安装完成"
}

main "$@"
