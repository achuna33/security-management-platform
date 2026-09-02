#!/bin/sh
# 在完全断网的干净 Rocky Linux 9 容器中验证离线 RPM 依赖闭包。
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

ROOT_DIR="${OFFLINE_ROOT:-$(release_root_dir)}"
TARGET_ARCH="$(release_target_arch)"
RUNTIME_TAG="${RUNTIME_TAG:-el9}"

case "$TARGET_ARCH" in
  x86_64) DOCKER_ARCH="amd64" ;;
  aarch64) DOCKER_ARCH="arm64" ;;
  *)
    release_err "不支持的离线事务测试架构: $TARGET_ARCH"
    exit 1
    ;;
esac

if [ -d "$ROOT_DIR/third-party" ]; then
  THIRD_PARTY="$ROOT_DIR/third-party"
else
  THIRD_PARTY="$ROOT_DIR"
fi

RUNTIME_RPMS="$THIRD_PARTY/runtime-${RUNTIME_TAG}-${TARGET_ARCH}/rpms"
MYSQL_RPMS="$THIRD_PARTY/mysql-${RUNTIME_TAG}-${TARGET_ARCH}/runtime-rpms"
SQUID_RPMS="$THIRD_PARTY/squid/${TARGET_ARCH}"
if [ -d "$THIRD_PARTY/squid/${RUNTIME_TAG}-${TARGET_ARCH}" ]; then
  SQUID_RPMS="$THIRD_PARTY/squid/${RUNTIME_TAG}-${TARGET_ARCH}"
fi
UV_DIR="$THIRD_PARTY/tools/uv-${TARGET_ARCH}"
WEAVIATE_DIR="$THIRD_PARTY/weaviate/${TARGET_ARCH}"

require_rpms() {
  _label="$1"
  _dir="$2"
  if [ ! -d "$_dir" ] || ! find "$_dir" -maxdepth 1 -type f -name '*.rpm' -print -quit | grep -q .; then
    release_err "$_label 离线 RPM 目录缺失或为空: $_dir"
    exit 1
  fi
}

require_rpms "runtime" "$RUNTIME_RPMS"
require_rpms "MySQL" "$MYSQL_RPMS"
require_rpms "Squid" "$SQUID_RPMS"

[ -x "$UV_DIR/uv" ] || {
  release_err "uv 离线二进制缺失: $UV_DIR/uv"
  exit 1
}
[ -x "$WEAVIATE_DIR/weaviate" ] || {
  release_err "Weaviate 离线二进制缺失: $WEAVIATE_DIR/weaviate"
  exit 1
}

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  release_err "完全离线事务验证需要可用的 Docker 构建环境"
  exit 1
fi

case "$RUNTIME_TAG" in
  el7|centos7|rhel7|linux7) TEST_IMAGE="${OFFLINE_TEST_IMAGE:-centos:7}" ;;
  *) TEST_IMAGE="${OFFLINE_TEST_IMAGE:-rockylinux:9}" ;;
esac
release_info "断网验证 RPM 事务: $TEST_IMAGE / $TARGET_ARCH"
docker run --rm --network none --platform "linux/${DOCKER_ARCH}" \
  -v "$RUNTIME_RPMS:/offline/runtime:ro" \
  -v "$MYSQL_RPMS:/offline/mysql:ro" \
  -v "$SQUID_RPMS:/offline/squid:ro" \
  -v "$UV_DIR:/offline/uv:ro" \
  -v "$WEAVIATE_DIR:/offline/weaviate:ro" \
  "$TEST_IMAGE" bash -lc '
    set -euo pipefail

    check_duplicate_names() {
      local label="$1"
      local dir="$2"
      local duplicates
      duplicates="$(rpm -qp --qf "%{NAME}\n" "$dir"/*.rpm 2>/dev/null | LC_ALL=C sort | uniq -d)"
      if [ -n "$duplicates" ]; then
        printf "[ERR] %s 包含同名 RPM 多版本:\n%s\n" "$label" "$duplicates" >&2
        return 1
      fi
    }

    check_duplicate_names runtime /offline/runtime
    check_duplicate_names mysql /offline/mysql
    check_duplicate_names squid /offline/squid

    install_pkgs() {
      local repo="$1"
      shift
      if command -v dnf >/dev/null 2>&1; then
        dnf install -y --allowerasing --disablerepo="*" \
          --repofrompath=offline-${repo},file:///offline/${repo} \
          --setopt=offline-${repo}.gpgcheck=0 \
          --setopt=offline-${repo}.module_hotfixes=1 "$@"
      else
        yum --disablerepo="*" localinstall -y /offline/${repo}/*.rpm
      fi
    }

    printf "[INFO] 安装 runtime RPM（网络已禁用）...\n"
    install_pkgs runtime \
      java-1.8.0-openjdk-headless curl git nginx iproute nmap-ncat \
      postgresql-server postgresql-contrib redis

    command -v nginx >/dev/null
    command -v psql >/dev/null
    command -v postgres >/dev/null
    command -v redis-server >/dev/null
    rpm -q java-1.8.0-openjdk-headless >/dev/null

    printf "[INFO] 安装 MySQL RPM（网络已禁用）...\n"
    install_pkgs mysql mysql-server || install_pkgs mysql mysql-community-server
    command -v mysqld >/dev/null
    command -v mysql >/dev/null

    printf "[INFO] 安装 Squid RPM（网络已禁用）...\n"
    install_pkgs squid squid
    command -v squid >/dev/null

    /offline/uv/uv --version
    timeout 10 /offline/weaviate/weaviate --help >/dev/null

    printf "[OK] runtime/MySQL/Squid 离线事务与关键二进制验证通过\n"
  '
