#!/bin/sh
# 打包 RHEL 系 Linux x86_64/aarch64 运行环境离线 RPM + uv + Weaviate + Python wheels
# 在有网络的目标同系发行版上执行，产物供 install.sh 完全离线安装
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

ROOT_DIR="$(release_root_dir)"
cd "$ROOT_DIR"

detect_runtime_tag() {
  if [ -n "${RUNTIME_TAG:-}" ]; then
    printf '%s\n' "$RUNTIME_TAG"
    return 0
  fi
  if [ -f /etc/os-release ]; then
    _id="$(awk -F= '$1=="ID"{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null)"
    _ver="$(awk -F= '$1=="VERSION_ID"{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null)"
    _major="$(printf '%s\n' "$_ver" | awk -F. 'NF { print $1; exit }')"
    if [ -n "$_id" ] && [ -n "$_major" ]; then
      printf '%s\n' "${_id}${_major}"
      return 0
    fi
  fi
  printf '%s\n' "el9"
}

normalize_runtime_arch() {
  _arch="${TARGET_ARCH:-$(uname -m 2>/dev/null || true)}"
  case "$_arch" in
    x86_64|amd64) printf '%s\n' x86_64 ;;
    aarch64|arm64) printf '%s\n' aarch64 ;;
    *) printf '%s\n' "$_arch" ;;
  esac
}

RUNTIME_TAG="$(detect_runtime_tag)"
RUNTIME_ARCH="$(normalize_runtime_arch)"
DOCKER_PLATFORM_ARCH="amd64"
[ "$RUNTIME_ARCH" = "aarch64" ] && DOCKER_PLATFORM_ARCH="arm64"

OUT_BASE="${THIRD_PARTY_DIR:-$ROOT_DIR/third-party}"
RPM_DIR="$OUT_BASE/runtime-${RUNTIME_TAG}/rpms"
TOOLS_DIR="$OUT_BASE/tools"
WEAVIATE_DIR="$OUT_BASE/weaviate"
WHEELS_DIR="$OUT_BASE/python-wheels"
JDK_DIR="$OUT_BASE/jdk"

WEAVIATE_VERSION="${WEAVIATE_VERSION:-1.27.0}"
UV_VERSION="${UV_VERSION:-0.6.14}"

mkdir -p "$RPM_DIR" "$TOOLS_DIR/uv" "$WEAVIATE_DIR" "$WHEELS_DIR" "$JDK_DIR"

download_rpms_in_container() {
  release_info "在 Rocky Linux 9 (${RUNTIME_ARCH}) 容器中下载 runtime RPM ..."
  docker run --rm --platform "linux/${DOCKER_PLATFORM_ARCH}" \
    -e HTTP_PROXY= -e HTTPS_PROXY= -e ALL_PROXY= \
    -e http_proxy= -e https_proxy= -e all_proxy= \
    -v "$RPM_DIR:/out:rw" \
    rockylinux:9 bash -lc '
      set -eu
      dnf install -y dnf-plugins-core >/dev/null
      cd /out
      dnf download --resolve --allowerasing --destdir=/out \
        java-1.8.0-openjdk-headless \
        java-21-openjdk-headless \
        java-17-openjdk-headless \
        curl git nginx iproute nmap-ncat \
        python3 python3-pip python3.11 python3.11-pip \
        gcc python3.11-devel gmp-devel mpfr-devel libmpc-devel \
        postgresql-server postgresql-contrib redis \
        nodejs npm \
        2>/dev/null || true
      ls -1 /out/*.rpm 2>/dev/null | wc -l
    '
}

download_rpms_native() {
  release_info "本机 dnf download runtime RPM -> $RPM_DIR"
  if ! command -v dnf >/dev/null 2>&1; then
    release_err "需要 dnf（目标 RHEL 系发行版）或 Docker"
    return 1
  fi
  dnf install -y dnf-plugins-core >/dev/null 2>&1 || true
  dnf download --resolve --allowerasing --destdir="$RPM_DIR" \
    java-1.8.0-openjdk-headless \
    java-21-openjdk-headless \
    java-17-openjdk-headless \
    curl git nginx iproute nmap-ncat \
    python3 python3-pip python3.11 python3.11-pip \
    gcc python3.11-devel gmp-devel mpfr-devel libmpc-devel \
    postgresql-server postgresql-contrib redis \
    nodejs npm \
    2>/dev/null || true
}

download_weaviate() {
  wa_tag="v${WEAVIATE_VERSION}"
  dest="$WEAVIATE_DIR/weaviate"
  if [ -x "$dest" ]; then
    release_info "Weaviate 已存在: $dest"
    return 0
  fi
  case "$RUNTIME_ARCH" in
    aarch64) _wa_arch="arm64" ;;
    *) _wa_arch="amd64" ;;
  esac
  for suffix in "linux-${_wa_arch}" "${_wa_arch}"; do
    url="https://github.com/weaviate/weaviate/releases/download/${wa_tag}/weaviate-${wa_tag}-${suffix}"
    release_info "下载 Weaviate: $url"
    if curl -fsSL --retry 3 "$url" -o "$dest"; then
      chmod +x "$dest"
      return 0
    fi
  done
  release_err "Weaviate 下载失败"
  return 1
}

download_uv() {
  dest="$TOOLS_DIR/uv/uv"
  if [ -x "$dest" ]; then
    release_info "uv 已存在: $dest"
    return 0
  fi
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap 'rm -rf "$tmp"' EXIT
  case "$RUNTIME_ARCH" in
    aarch64) _uv_arch="aarch64" ;;
    *) _uv_arch="x86_64" ;;
  esac
  url="https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-${_uv_arch}-unknown-linux-gnu.tar.gz"
  release_info "下载 uv ${UV_VERSION} ..."
  curl -fsSL "$url" | tar -xzf - -C "$tmp"
  _bin="$(find "$tmp" -name uv -type f | head -n1)"
  [ -n "$_bin" ] || { release_err "uv 解压失败"; return 1; }
  cp "$_bin" "$dest"
  chmod +x "$dest"
}

download_python_wheels() {
  if ls "$WHEELS_DIR"/*.whl >/dev/null 2>&1; then
    release_info "Python wheels 已存在: $WHEELS_DIR"
    return 0
  fi
  _py=""
  for _c in python3.11 python3 python; do
    command -v "$_c" >/dev/null 2>&1 && _py="$_c" && break
  done
  if [ -z "$_py" ]; then
    release_err "需要 python3 以下载 wheels"
    return 1
  fi
  release_info "下载 poetry / uv / pip / setuptools / wheel ..."
  "$_py" -m pip download -d "$WHEELS_DIR" \
    poetry uv pip setuptools wheel virtualenv platformdirs distlib filelock \
    2>/dev/null || "$_py" -m pip download -d "$WHEELS_DIR" poetry uv pip setuptools wheel
}

if [ "${SKIP_RUNTIME_RPMS:-0}" != "1" ]; then
  if [ "${USE_DOCKER:-1}" = "1" ] && command -v docker >/dev/null 2>&1; then
    download_rpms_in_container || download_rpms_native || release_info "RPM 下载跳过（可手动放入 third-party/runtime-*/rpms/）"
  else
    download_rpms_native || release_info "RPM 下载跳过"
  fi
fi

download_weaviate || true
download_uv || true
download_python_wheels || true

printf '%s\n' "offline=1" >"$OUT_BASE/.offline-install"
printf '%s\n' "packed_at=$(release_build_time)" >>"$OUT_BASE/.offline-install"

release_info "离线运行环境已就绪:"
_rpm_count="$(ls -1 "$RPM_DIR"/*.rpm 2>/dev/null | wc -l | tr -d ' ')"
echo "  RPM: ${_rpm_count:-0} 个"
[ -x "$TOOLS_DIR/uv/uv" ] && ls -lh "$TOOLS_DIR/uv/uv"
[ -x "$WEAVIATE_DIR/weaviate" ] && ls -lh "$WEAVIATE_DIR/weaviate"
_wheel_count="$(ls "$WHEELS_DIR"/*.whl 2>/dev/null | wc -l | tr -d ' ')"
echo "  Python wheels: ${_wheel_count:-0} 个"
release_info "标记: third-party/.offline-install"
release_info "运行时目录: third-party/runtime-${RUNTIME_TAG}/rpms"
