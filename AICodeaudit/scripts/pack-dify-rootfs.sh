#!/bin/sh
# 导出 Dify 官方镜像 rootfs，供裸机离线安装时用 chroot 方式启动（目标机无需 Docker）
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

ROOT_DIR="$(release_root_dir)"
cd "$ROOT_DIR"

normalize_arch() {
  _arch="${TARGET_ARCH:-$(uname -m 2>/dev/null || true)}"
  case "$_arch" in
    x86_64|amd64) printf '%s\n' x86_64 ;;
    aarch64|arm64) printf '%s\n' aarch64 ;;
    *) printf '%s\n' "$_arch" ;;
  esac
}

DIFY_VERSION="$(release_dify_version "$ROOT_DIR")"
DIFY_ARCH="$(normalize_arch)"
case "$DIFY_ARCH" in
  x86_64) DOCKER_PLATFORM=linux/amd64 ;;
  aarch64) DOCKER_PLATFORM=linux/arm64 ;;
  *) release_err "不支持的 Dify rootfs 架构: $DIFY_ARCH"; exit 1 ;;
esac

OUT_DIR="${THIRD_PARTY_DIR:-$ROOT_DIR/third-party}/dify-rootfs/${DIFY_ARCH}"
mkdir -p "$OUT_DIR"

API_IMAGE="${DIFY_API_IMAGE:-langgenius/dify-api:${DIFY_VERSION}}"
WEB_IMAGE="${DIFY_WEB_IMAGE:-langgenius/dify-web:${DIFY_VERSION}}"
PLUGIN_IMAGE="${DIFY_PLUGIN_DAEMON_IMAGE:-langgenius/dify-plugin-daemon:0.5.2-local}"

ensure_image() {
  _image="$1"
  if docker image inspect "$_image" >/dev/null 2>&1; then
    return 0
  fi
  release_info "拉取镜像: $_image (${DOCKER_PLATFORM})"
  docker pull --platform "$DOCKER_PLATFORM" "$_image"
}

export_rootfs() {
  _name="$1"
  _image="$2"
  _dest="$OUT_DIR/${_name}.tar.gz"
  if [ "${FORCE_REPACK:-0}" != "1" ] && [ -s "$_dest" ]; then
    release_info "rootfs 已存在: $_dest"
    return 0
  fi
  ensure_image "$_image"
  _tmp="${_dest}.tmp.$$"
  _cid="$(docker create --platform "$DOCKER_PLATFORM" "$_image")"
  trap 'docker rm "$_cid" >/dev/null 2>&1 || true; rm -f "$_tmp" 2>/dev/null || true' EXIT INT TERM
  release_info "导出 Dify rootfs: $_name <- $_image"
  docker export "$_cid" | gzip -1 >"$_tmp"
  docker rm "$_cid" >/dev/null
  trap - EXIT INT TERM
  mv "$_tmp" "$_dest"
  write_sha256_file "$_dest"
  ls -lh "$_dest" "${_dest}.sha256"
}

export_rootfs api "$API_IMAGE"
export_rootfs web "$WEB_IMAGE"
export_rootfs plugin-daemon "$PLUGIN_IMAGE"

cat >"$OUT_DIR/manifest.env" <<EOF
dify_version=${DIFY_VERSION}
arch=${DIFY_ARCH}
api_image=${API_IMAGE}
web_image=${WEB_IMAGE}
plugin_daemon_image=${PLUGIN_IMAGE}
packed_at=$(release_build_time)
mode=chroot-rootfs
EOF

release_info "Dify rootfs 已就绪: $OUT_DIR"
