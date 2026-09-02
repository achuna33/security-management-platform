#!/bin/sh
# 下载 Dify plugin-daemon 插件依赖 wheels（Python 3.12 / linux），供完全断网安装
# 用法:
#   TARGET_ARCH=x86_64 sh scripts/pack-plugin-python-wheels.sh
#   FORCE_PLUGIN_WHEELS=1 TARGET_ARCH=aarch64 sh scripts/pack-plugin-python-wheels.sh
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

ROOT_DIR="$(release_root_dir)"
cd "$ROOT_DIR"

normalize_runtime_arch() {
  _arch="${TARGET_ARCH:-$(uname -m 2>/dev/null || true)}"
  case "$_arch" in
    x86_64|amd64) printf '%s\n' x86_64 ;;
    aarch64|arm64) printf '%s\n' aarch64 ;;
    *) printf '%s\n' "$_arch" ;;
  esac
}

RUNTIME_ARCH="$(normalize_runtime_arch)"
DOCKER_PLATFORM_ARCH="amd64"
[ "$RUNTIME_ARCH" = "aarch64" ] && DOCKER_PLATFORM_ARCH="arm64"

OUT_BASE="${THIRD_PARTY_DIR:-$ROOT_DIR/third-party}"
PLUGIN_WHEELS_DIR="$OUT_BASE/python-wheels-plugins-${RUNTIME_ARCH}"
REQ_FILE="$OUT_BASE/plugin-python-requirements/requirements.txt"
MIN_WHEELS="${PLUGIN_WHEELS_MIN:-30}"

resolve_build_proxy() {
  # 优先可达的宿主机代理；否则空（直连）
  for _p in \
    "${HTTPS_PROXY:-}" "${https_proxy:-}" "${HTTP_PROXY:-}" "${http_proxy:-}" \
    "http://host.docker.internal:7890" "http://host.docker.internal:7891"; do
    [ -n "$_p" ] || continue
    _hp="${_p#*://}"
    _h="${_hp%%:*}"
    _port="${_hp##*:}"
    case "$_h" in
      host.docker.internal|127.0.0.1|localhost)
        # 在宿主机探测对应本地端口
        _local_port="$_port"
        if command -v nc >/dev/null 2>&1 && nc -z -w1 127.0.0.1 "$_local_port" 2>/dev/null; then
          printf '%s\n' "$_p"
          return 0
        fi
        ;;
      *)
        printf '%s\n' "$_p"
        return 0
        ;;
    esac
  done
  printf '\n'
}

download_plugin_python_wheels() {
  mkdir -p "$PLUGIN_WHEELS_DIR"
  if [ ! -f "$REQ_FILE" ]; then
    release_err "缺少插件依赖清单: $REQ_FILE"
    return 1
  fi
  _count="$(find "$PLUGIN_WHEELS_DIR" -maxdepth 1 -type f -name '*.whl' 2>/dev/null | wc -l | tr -d ' ')"
  if [ "${FORCE_PLUGIN_WHEELS:-0}" != "1" ] && [ "${_count:-0}" -ge "$MIN_WHEELS" ]; then
    release_info "插件 Python wheels 已存在: $PLUGIN_WHEELS_DIR (${_count} 个)"
    return 0
  fi
  if ! command -v docker >/dev/null 2>&1; then
    release_err "下载插件 wheels 需要 Docker"
    return 1
  fi

  _proxy="$(resolve_build_proxy)"
  release_info "下载插件依赖 wheels -> $PLUGIN_WHEELS_DIR (python 3.12 / linux/${DOCKER_PLATFORM_ARCH})"
  # 默认直连 PyPI（Docker Desktop 的 127.0.0.1/host 代理在跨架构容器里常不可达）
  # 需要代理时显式设置 BUILD_HTTP_PROXY
  if [ -n "${BUILD_HTTP_PROXY:-}" ]; then
    _proxy="$BUILD_HTTP_PROXY"
  else
    _proxy=""
  fi
  docker run --rm --platform "linux/${DOCKER_PLATFORM_ARCH}" \
    --network=host \
    -e HTTP_PROXY="${_proxy}" \
    -e HTTPS_PROXY="${_proxy}" \
    -e http_proxy="${_proxy}" \
    -e https_proxy="${_proxy}" \
    -e ALL_PROXY= \
    -e all_proxy= \
    -e NO_PROXY="*" \
    -e no_proxy="*" \
    -v "$REQ_FILE:/reqs/requirements.txt:ro" \
    -v "$PLUGIN_WHEELS_DIR:/out:rw" \
    python:3.12-slim \
    sh -lc 'set -eu
      unset ALL_PROXY all_proxy
      if [ -z "${HTTP_PROXY:-}${HTTPS_PROXY:-}${http_proxy:-}${https_proxy:-}" ]; then
        unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy
      fi
      python -m pip install -U pip >/dev/null
      python -m pip download -r /reqs/requirements.txt -d /out
      echo COUNT=$(ls -1 /out/*.whl 2>/dev/null | wc -l | tr -d " ")
    '

  _count="$(find "$PLUGIN_WHEELS_DIR" -maxdepth 1 -type f -name '*.whl' 2>/dev/null | wc -l | tr -d ' ')"
  if [ "${_count:-0}" -lt "$MIN_WHEELS" ]; then
    release_err "插件 wheels 数量不足: ${_count:-0} < $MIN_WHEELS ($PLUGIN_WHEELS_DIR)"
    return 1
  fi
  release_info "插件 Python wheels 就绪: ${_count} 个 -> $PLUGIN_WHEELS_DIR"
}

download_plugin_python_wheels
