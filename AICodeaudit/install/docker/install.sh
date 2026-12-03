#!/bin/sh
# AICodeaudit 一键安装（macOS / Linux / POSIX sh）；AI 审计为自建 Agent，直连模型供应商
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$INSTALL_DIR/../.." && pwd)"
cd "$ROOT_DIR"

NO_BUILD=0
STANDALONE=0
INSTALL_PROFILE=""
IMAGES_TARBALLS=""
UPGRADE_FROM=""

usage() {
  cat <<'EOF'
用法: ./install.sh 或 ./install/docker/install.sh [选项]

  --profile MODE  部署剖面（写入 .env COMPOSE_MODE）：
                    core        仅代码审计
                    full        同 core（兼容旧名）
                    standalone  代码审计 + 漏洞运营（别名 platform）
                    full-stack  代码审计 + 漏洞运营
  --standalone    同 --profile standalone（兼容旧参数）
  --images 路径   导入镜像包后再启动（可重复指定）。镜像版发布包必用：
                    ./install.sh --images ../aicodeaudit-backend-images-<版本>-linux-amd64.tar.gz
  --upgrade-from 旧目录
                  升级：沿用旧版本安装目录的 .env（数据库密码、JWT 密钥、token、引擎开关）。
                  本目录没有 .env 时才生效；镜像版解压新版本到新目录后应带上此参数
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
    --images)
      if [ -z "${2:-}" ]; then
        echo "未知参数: --images 需要镜像包路径" >&2
        usage
        exit 1
      fi
      IMAGES_TARBALLS="${IMAGES_TARBALLS:+${IMAGES_TARBALLS}
}$2"
      shift 2
      ;;
    --upgrade-from)
      if [ -z "${2:-}" ]; then
        echo "未知参数: --upgrade-from 需要旧版本安装目录" >&2
        usage
        exit 1
      fi
      UPGRADE_FROM="$2"
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 1 ;;
  esac
done

. "$INSTALL_DIR/compose-common.sh"

# --images 可多次指定；按换行分隔保存，路径可含空格
load_images_tarballs() {
  [ -n "$IMAGES_TARBALLS" ] || return 0
  __ifs="$IFS"
  IFS="
"
  # shellcheck disable=SC2086
  set -- $IMAGES_TARBALLS
  IFS="$__ifs"
  for __f in "$@"; do
    load_images_tarball "$__f"
  done
}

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
    return 0
  fi
  # 升级：沿用旧版本目录的 .env。数据库密码、JWT 密钥、各类 token、引擎开关都必须与数据卷一致，
  # 重新生成会导致 backend 连不上旧数据卷里的数据库。
  if [ -n "$UPGRADE_FROM" ]; then
    if [ ! -f "$UPGRADE_FROM/.env" ]; then
      error "--upgrade-from 指定的目录中没有 .env: $UPGRADE_FROM"
      exit 1
    fi
    cp "$UPGRADE_FROM/.env" "$ROOT_DIR/.env"
    info "已沿用旧版本目录的 .env: $UPGRADE_FROM/.env"
    return 0
  fi
  # 守卫：本项目已有数据卷却没有 .env（典型的「解压新版本到新目录」）。绝不静默生成新密码。
  if is_release_layout && release_volume_exists mysql_data; then
    error "检测到已有安装的数据卷，但本目录没有 .env，已中止（避免生成新密码后连不上旧数据）。"
    error "升级：./install.sh --upgrade-from <旧版本安装目录> --images <镜像包>"
    error "全新安装：先备份并删除旧数据卷（docker volume ls | grep mysql_data），或改 .env.example 的 COMPOSE_PROJECT_NAME。"
    exit 1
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
  check_compose_for_release

  # 先确定 .env（新建 / 升级沿用 / 有数据卷却无 .env 时中止），再导入镜像——
  # 避免在守卫拒绝安装之前就已经导入数 GB 镜像
  ensure_env_file

  if [ -n "$IMAGES_TARBALLS" ]; then
    load_images_tarballs
  fi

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
  ensure_release_images_loaded

  if [ "$NO_BUILD" -eq 0 ] && ! is_release_layout; then
    info "启动容器（首次可能需数分钟）..."
    compose up -d --build
  else
    info "启动容器（不构建镜像；镜像版使用已导入的预构建镜像）..."
    compose_up
  fi

  info "等待服务就绪..."
  wait_for_services "$app_port_check"

  compose ps
  print_access_summary "安装完成"
}

main "$@"
