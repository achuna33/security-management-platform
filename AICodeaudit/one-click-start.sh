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

  Docker 镜像版（含 docker-compose.release.yml）会在本目录或同级目录自动查找同版本的
  后端镜像包 aicodeaudit-backend-images-<版本>-*.tar.gz；找不到时用 --images 指定。

  --install-only      只安装不启动
  --start-only        只启动（假定已安装）
  --standalone        Docker 版：代码审计 + 漏洞运营剖面
  --images 路径       后端镜像包（可重复；镜像版用）
  --upgrade-from 目录 升级：沿用旧版本安装目录的 .env（镜像版解压新版本到新目录时使用）
  -h, --help          显示帮助
EOF
}

INSTALL_ONLY=0
START_ONLY=0
STANDALONE=0
IMAGES_TARBALLS=""
UPGRADE_FROM=""

while [ $# -gt 0 ]; do
  case "$1" in
    --install-only) INSTALL_ONLY=1; shift ;;
    --start-only) START_ONLY=1; shift ;;
    --standalone) STANDALONE=1; shift ;;
    --images)
      [ -n "${2:-}" ] || { err "--images 需要镜像包路径"; usage; exit 1; }
      IMAGES_TARBALLS="${IMAGES_TARBALLS:+${IMAGES_TARBALLS}
}$2"
      shift 2
      ;;
    --upgrade-from)
      [ -n "${2:-}" ] || { err "--upgrade-from 需要旧版本安装目录"; usage; exit 1; }
      UPGRADE_FROM="$2"
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) err "未知参数: $1"; usage; exit 1 ;;
  esac
done

is_docker_edition() {
  [ -f "$ROOT/docker-compose.yml" ] || [ -f "$ROOT/docker-compose.standalone.yml" ]
}

# 镜像版发布包：全部服务用预构建镜像（docker load 导入），不从源码构建
is_release_layout() {
  [ -f "$ROOT/docker-compose.release.yml" ]
}

is_native_edition() {
  [ -f "$ROOT/install/native/install.sh" ]
}

docker_needs_install() {
  [ ! -f "$ROOT/.env" ] && return 0
  return 1
}

native_needs_install() {
  [ ! -f "$ROOT/config/application-local.properties" ] && return 0
  return 1
}

run_docker() {
  chmod +x "$ROOT/install.sh" "$ROOT/start.sh" "$ROOT/stop.sh" "$ROOT/status.sh" 2>/dev/null || true
  # 源码仓库：缺 .env 时先从模板创建。镜像版交给 install.sh 决定（升级沿用旧 .env；
  # 已有数据卷却无 .env 时中止），不能在这里抢先创建——那会绕过守卫并生成对不上数据卷的新密码。
  if ! is_release_layout && [ ! -f "$ROOT/.env" ] && [ -f "$ROOT/.env.example" ]; then
    info "创建 .env（来自 .env.example）"
    cp "$ROOT/.env.example" "$ROOT/.env"
  fi

  if [ "$START_ONLY" -eq 0 ] && { [ "$INSTALL_ONLY" -eq 1 ] || docker_needs_install; }; then
    set --
    [ "$STANDALONE" -eq 1 ] && set -- "$@" --standalone
    [ -n "$UPGRADE_FROM" ] && set -- "$@" --upgrade-from "$UPGRADE_FROM"
    # --images 可多次指定；按换行分隔保存，路径可含空格
    if [ -n "$IMAGES_TARBALLS" ]; then
      __ifs="$IFS"
      IFS="
"
      for __f in $IMAGES_TARBALLS; do set -- "$@" --images "$__f"; done
      IFS="$__ifs"
    fi
    # 镜像版未指定时，按 MANIFEST 的版本号在本目录 / 同级目录查找后端镜像包
    if is_release_layout && [ -z "$IMAGES_TARBALLS" ]; then
      __ver="$(grep -E '^version=' "$ROOT/MANIFEST.txt" 2>/dev/null | tail -n1 | sed 's/^version=//' | tr -d '\r')"
      for __f in "$ROOT"/aicodeaudit-backend-images-"$__ver"-*.tar.gz \
                 "$ROOT"/../aicodeaudit-backend-images-"$__ver"-*.tar.gz; do
        [ -f "$__f" ] || continue
        set -- "$@" --images "$__f"
        info "使用后端镜像包: $__f"
        break
      done
    fi
    info "执行 Docker 安装 ..."
    sh "$ROOT/install.sh" "$@"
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
    if is_release_layout; then
      info "识别为 Docker 安装版（镜像版：使用预构建镜像，不从源码构建）"
    else
      info "识别为 Docker 安装版"
    fi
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
