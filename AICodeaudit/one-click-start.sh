#!/bin/sh
# AICodeaudit 一键启动：未安装则先安装，再启动（Docker / Native 自动识别）
set -eu

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

usage() {
  cat <<'EOF'
用法: ./一键启动.sh  或  ./one-click-start.sh [选项]

  自动识别发布包类型：
    - Docker 版：含 docker-compose.yml → install.sh + start.sh
    - Native 版：含 install/native/install.sh → 安装向导 / 启动

  --install-only   只安装不启动
  --start-only     只启动（假定已安装）
  --standalone     Docker 版：仅 AICodeaudit（不启 Dify）
  -h, --help       显示帮助

离线 Dify：若存在 third-party/dify-offline-*.tar.gz，安装时优先使用，无需访问 GitHub。
EOF
}

INSTALL_ONLY=0
START_ONLY=0
STANDALONE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --install-only) INSTALL_ONLY=1; shift ;;
    --start-only) START_ONLY=1; shift ;;
    --standalone) STANDALONE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) err "未知参数: $1"; usage; exit 1 ;;
  esac
done

is_docker_edition() {
  [ -f "$ROOT/docker-compose.yml" ] || [ -f "$ROOT/docker-compose.standalone.yml" ]
}

is_native_edition() {
  [ -f "$ROOT/install/native/install.sh" ]
}

docker_needs_install() {
  [ ! -f "$ROOT/.env" ] && return 0
  # 非 standalone 时需要 Dify 目录
  if [ "$STANDALONE" -eq 0 ]; then
    dify_dir=""
    if [ -f "$ROOT/.env" ]; then
      dify_dir="$(grep -E '^[[:space:]]*DIFY_DOCKER_DIR=' "$ROOT/.env" 2>/dev/null | tail -n1 \
        | sed -E 's/^[[:space:]]*DIFY_DOCKER_DIR=//' | tr -d '\r' | sed -E 's/^["'\'']|["'\'']$//g')"
    fi
    if [ -z "$dify_dir" ]; then
      dify_dir="../dify/docker"
    fi
    case "$dify_dir" in
      /*) ;;
      *) dify_dir="$ROOT/$dify_dir" ;;
    esac
    if [ ! -f "$dify_dir/docker-compose.yaml" ] && [ ! -f "$dify_dir/docker-compose.yml" ]; then
      return 0
    fi
  fi
  return 1
}

native_needs_install() {
  [ ! -f "$ROOT/config/application-local.properties" ] && return 0
  return 1
}

run_docker() {
  chmod +x "$ROOT/install.sh" "$ROOT/start.sh" "$ROOT/stop.sh" "$ROOT/status.sh" 2>/dev/null || true
  if [ ! -f "$ROOT/.env" ] && [ -f "$ROOT/.env.example" ]; then
    info "创建 .env（来自 .env.example）"
    cp "$ROOT/.env.example" "$ROOT/.env"
  fi

  if [ "$START_ONLY" -eq 0 ] && { [ "$INSTALL_ONLY" -eq 1 ] || docker_needs_install; }; then
    info "执行 Docker 安装 ..."
    if [ "$STANDALONE" -eq 1 ]; then
      sh "$ROOT/install.sh" --standalone
    else
      sh "$ROOT/install.sh"
    fi
  fi

  if [ "$INSTALL_ONLY" -eq 1 ]; then
    info "安装完成（--install-only）"
    return 0
  fi

  info "启动服务 ..."
  if [ "$STANDALONE" -eq 1 ]; then
    # standalone 由 install 写入 COMPOSE 模式；start 会读 .env
    sh "$ROOT/start.sh" || true
  else
    sh "$ROOT/start.sh"
  fi
}

run_native() {
  chmod +x "$ROOT/install/native/"*.sh 2>/dev/null || true
  if [ "$START_ONLY" -eq 0 ] && { [ "$INSTALL_ONLY" -eq 1 ] || native_needs_install; }; then
    info "执行 Native 安装向导 ..."
    if [ "$(id -u)" -eq 0 ]; then
      sh "$ROOT/install/native/install.sh"
    else
      if command -v sudo >/dev/null 2>&1; then
        sudo sh "$ROOT/install/native/install.sh"
      else
        err "Native 安装需要 root 或 sudo"
        exit 1
      fi
    fi
  fi

  if [ "$INSTALL_ONLY" -eq 1 ]; then
    info "安装完成（--install-only）"
    return 0
  fi

  info "启动服务 ..."
  sh "$ROOT/install/native/start-native.sh"
}

main() {
  info "AICodeaudit 一键启动"
  info "工作目录: $ROOT"

  if is_docker_edition; then
    info "识别为 Docker 安装版"
    run_docker
  elif is_native_edition; then
    info "识别为 Native（非 Docker）安装版"
    run_native
  else
    err "无法识别包类型：需要 docker-compose.yml 或 install/native/install.sh"
    exit 1
  fi
}

main
