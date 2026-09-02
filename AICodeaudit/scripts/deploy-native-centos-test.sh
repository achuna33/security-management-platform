#!/bin/sh
# 将 native 安装程序同步到本地 Docker 容器并在 Rocky/RHEL 环境试跑
# 用法:
#   sh scripts/deploy-native-centos-test.sh
#   RUN_INSTALL=1 sh scripts/deploy-native-centos-test.sh
#   RUN_VERIFY=1 sh scripts/deploy-native-centos-test.sh
#
# 环境变量:
#   CENTOS_TEST_CONTAINER   容器名（默认 centos-test2）
#   RHEL_TEST_IMAGE         镜像（默认 rockylinux/rockylinux:9-ubi-init，含 systemd）
#   CONTAINER_INSTALL_DIR   容器内路径（默认 /opt/aicodeaudit-native-0.0.1）
#   RECREATE_CONTAINER=1    非 RHEL/Rocky 镜像时自动重建容器（默认 1）
#   SYNC_WORKSPACE=1        同时同步到 /workspace/AICodeaudit/install/native
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

ROOT_DIR="$(release_root_dir)"
cd "$ROOT_DIR"

CONTAINER="${CENTOS_TEST_CONTAINER:-centos-test2}"
RHEL_IMAGE="${RHEL_TEST_IMAGE:-rockylinux/rockylinux:9-ubi-init}"
RECREATE_CONTAINER="${RECREATE_CONTAINER:-1}"
INSTALL_DIR="${CONTAINER_INSTALL_DIR:-/opt/aicodeaudit-native-0.0.1}"
WORKSPACE_NATIVE="${CONTAINER_WORKSPACE_DIR:-/workspace/AICodeaudit/install/native}"
VERSION="$(resolve_release_version)"
DIST_PKG="$ROOT_DIR/Releases/dist/aicodeaudit-native-${VERSION}"
STAGING="/tmp/aicodeaudit-native-staging-$$"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

cleanup() {
  rm -rf "$STAGING"
}
trap cleanup EXIT

if ! command -v docker >/dev/null 2>&1; then
  err "未找到 docker 命令"
  exit 1
fi

container_is_rhel_like() {
  img="$1"
  case "$img" in
    *rockylinux*|*centos*|*rhel*|*almalinux*|*oraclelinux*|*ubi8*|*ubi9*) return 0 ;;
  esac
  return 1
}

create_rhel_container() {
  info "创建 RHEL 测试容器 $CONTAINER ($RHEL_IMAGE) ..."
  docker pull "$RHEL_IMAGE" >/dev/null 2>&1 || true
  docker run -d --name "$CONTAINER" \
    --privileged \
    --tmpfs /run \
    --tmpfs /run/lock \
    --cgroupns=private \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    "$RHEL_IMAGE"
  sleep 5
}

ensure_container() {
  if docker inspect "$CONTAINER" >/dev/null 2>&1; then
    img="$(docker inspect "$CONTAINER" --format '{{.Config.Image}}')"
    if container_is_rhel_like "$img"; then
      info "使用已有容器 $CONTAINER (镜像: $img)"
      return 0
    fi
    warn "容器 $CONTAINER 使用镜像 $img，不适合 RHEL 裸机安装测试"
    if [ "$RECREATE_CONTAINER" = "1" ]; then
      info "删除并重建为 $RHEL_IMAGE ..."
      docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
      create_rhel_container
      return 0
    fi
    err "请设置 RECREATE_CONTAINER=1 或手动重建容器"
    exit 1
  fi
  create_rhel_container
}

ensure_container

status="$(docker inspect "$CONTAINER" --format '{{.State.Status}}')"
if [ "$status" != "running" ]; then
  info "启动容器 $CONTAINER ..."
  docker start "$CONTAINER" >/dev/null
  sleep 2
fi

if [ ! -d "$DIST_PKG" ]; then
  info "未找到 $DIST_PKG，先打包 native 发行版 ..."
  sh "$SCRIPT_DIR/pack-native-release.sh"
fi

info "准备安装包（发行版 + 最新 install/native 脚本）..."
mkdir -p "$STAGING"
cp -R "$DIST_PKG/." "$STAGING/"
mkdir -p "$STAGING/install/native"
cp -R "$ROOT_DIR/install/native/." "$STAGING/install/native/"
chmod +x "$STAGING/install/native/"*.sh 2>/dev/null || true
chmod +x "$STAGING/install/native/lib/"*.sh 2>/dev/null || true
chmod +x "$STAGING/install/native/neo4j/"*.sh 2>/dev/null || true

info "复制到容器 $CONTAINER:$INSTALL_DIR ..."
docker exec "$CONTAINER" mkdir -p "$INSTALL_DIR"
docker cp "$STAGING/." "$CONTAINER:$INSTALL_DIR/"

if [ "${SYNC_WORKSPACE:-0}" = "1" ]; then
  if docker exec "$CONTAINER" test -d "$(dirname "$WORKSPACE_NATIVE")" 2>/dev/null; then
    info "同步到 $CONTAINER:$WORKSPACE_NATIVE ..."
    docker exec "$CONTAINER" mkdir -p "$WORKSPACE_NATIVE"
    docker cp "$ROOT_DIR/install/native/." "$CONTAINER:$WORKSPACE_NATIVE/"
  else
    info "跳过 workspace 同步（$WORKSPACE_NATIVE 父目录不存在）"
  fi
fi

info "容器内文件:"
docker exec "$CONTAINER" ls -la "$INSTALL_DIR/install/native/"

info "完成。容器内安装路径: $CONTAINER:$INSTALL_DIR"
info "进入容器: docker exec -it $CONTAINER bash"
info "运行向导: docker exec -it $CONTAINER bash -c 'cd $INSTALL_DIR && sudo sh install/native/install.sh'"

if [ "${RUN_INSTALL:-0}" = "1" ]; then
  LOG="/tmp/aicodeaudit-native-install-$$.log"
  info "在容器内试跑一键安装（日志: $LOG）..."
  warn "完整安装含 Dify 依赖，可能需 15–30 分钟"
  warn "随机凭据将写入 install/native/.logs/install.log"
  docker exec "$CONTAINER" bash -c "
    set -eu
    cd '$INSTALL_DIR'
    dnf install -y sudo >/dev/null 2>&1 || yum install -y sudo >/dev/null 2>&1 || true
    export AICODEAUDIT_NONINTERACTIVE=1
    sh install/native/install.sh
  " 2>&1 | tee "$LOG" || {
    warn "安装脚本退出非 0，见 $LOG"
    warn "可补装失败组件: docker exec $CONTAINER bash -c 'cd $INSTALL_DIR && sh install/native/retry-install.sh'"
  }
fi

if [ "${RUN_VERIFY:-0}" = "1" ]; then
  info "运行验证脚本 ..."
  docker exec "$CONTAINER" bash -c "cd '$INSTALL_DIR' && sh install/native/check-prereqs.sh" || true
fi
