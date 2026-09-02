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
RPM_DIR="$OUT_BASE/runtime-${RUNTIME_TAG}-${RUNTIME_ARCH}/rpms"
MYSQL_DIR="$OUT_BASE/mysql-${RUNTIME_TAG}-${RUNTIME_ARCH}"
MYSQL_RPM_DIR="$MYSQL_DIR/runtime-rpms"
MYSQL_TAR="$MYSQL_DIR/mysql-${RUNTIME_TAG}-${RUNTIME_ARCH}.runtime-rpms.tar"
SQUID_RPM_DIR="$OUT_BASE/squid/${RUNTIME_ARCH}"
case "$RUNTIME_TAG" in
  el7|centos7|rhel7|linux7) SQUID_RPM_DIR="$OUT_BASE/squid/el7-${RUNTIME_ARCH}" ;;
esac
TOOLS_DIR="$OUT_BASE/tools"
UV_DIR="$TOOLS_DIR/uv-${RUNTIME_ARCH}"
WEAVIATE_DIR="$OUT_BASE/weaviate/${RUNTIME_ARCH}"
WHEELS_DIR="$OUT_BASE/python-wheels-${RUNTIME_ARCH}"
PLUGIN_WHEELS_DIR="$OUT_BASE/python-wheels-plugins-${RUNTIME_ARCH}"
JDK_DIR="$OUT_BASE/jdk"

WEAVIATE_VERSION="${WEAVIATE_VERSION:-1.27.0}"
UV_VERSION="${UV_VERSION:-0.6.14}"
RUNTIME_CORE_PACKAGES_EL7="java-1.8.0-openjdk-headless curl git nginx iproute nmap-ncat postgresql-server postgresql-contrib redis"
RUNTIME_CORE_PACKAGES_EL9="java-1.8.0-openjdk-headless java-11-openjdk-headless java-17-openjdk-headless curl git nginx iproute nmap-ncat python3 python3-pip python3.11 python3.11-pip postgresql-server postgresql-contrib redis nodejs"

mkdir -p "$RPM_DIR" "$MYSQL_RPM_DIR" "$SQUID_RPM_DIR" "$UV_DIR" "$WEAVIATE_DIR" "$WHEELS_DIR" "$PLUGIN_WHEELS_DIR" "$JDK_DIR"

if [ "${FORCE_REPACK:-0}" = "1" ]; then
  # 保留已手工/额外下载的 PostgreSQL 15 与依赖（EL7 离线必需，vault 默认只有 PG 9.2）
  _keep_dir="${RPM_DIR}/.keep-pg15.$$"
  mkdir -p "$_keep_dir"
  for _pat in postgresql15*.rpm libicu*.rpm libzstd*.rpm; do
    for _f in "$RPM_DIR"/$_pat; do
      [ -f "$_f" ] || continue
      mv "$_f" "$_keep_dir/" 2>/dev/null || true
    done
  done
  rm -f "$RPM_DIR"/*.rpm "$MYSQL_RPM_DIR"/*.rpm "$SQUID_RPM_DIR"/*.rpm "$WHEELS_DIR"/*.whl 2>/dev/null || true
  rm -f "$MYSQL_TAR" "$MYSQL_DIR/checksums.sha256" 2>/dev/null || true
  if ls "$_keep_dir"/*.rpm >/dev/null 2>&1; then
    mv "$_keep_dir"/*.rpm "$RPM_DIR/" 2>/dev/null || true
    release_info "已保留 PostgreSQL15/libicu/libzstd 离线 RPM"
  fi
  rmdir "$_keep_dir" 2>/dev/null || rm -rf "$_keep_dir" 2>/dev/null || true
fi

resolve_build_proxy() {
  _proxy="${BUILD_PROXY:-}"
  _auto_proxy=1
  case "$_proxy" in
    none|direct|0)
      _proxy=""
      _auto_proxy=0
      ;;
  esac
  if [ "$_auto_proxy" -eq 1 ] && [ -z "$_proxy" ] && command -v nc >/dev/null 2>&1 \
    && nc -z 127.0.0.1 7891 >/dev/null 2>&1; then
    _proxy="http://host.docker.internal:7891"
  fi
  printf '%s\n' "$_proxy"
}

# EL7 自带 PG 9.2 无法跑 Dify；把 PGDG PostgreSQL 15 + libicu/libzstd 打进离线 RPM 目录
ensure_postgresql15_offline_rpms() {
  case "$RUNTIME_TAG" in
    el7|centos7|rhel7|linux7) ;;
    *) return 0 ;;
  esac
  [ "$RUNTIME_ARCH" = "x86_64" ] || {
    release_info "跳过 PostgreSQL15 RPM（当前仅打入 el7/x86_64）"
    return 0
  }
  _need=0
  for _pat in postgresql15-15*.rpm postgresql15-libs-*.rpm postgresql15-server-*.rpm postgresql15-contrib-*.rpm; do
    ls "$RPM_DIR"/$_pat >/dev/null 2>&1 || _need=1
  done
  ls "$RPM_DIR"/libicu-*.rpm >/dev/null 2>&1 || _need=1
  ls "$RPM_DIR"/libzstd-*.rpm >/dev/null 2>&1 || _need=1
  if [ "$_need" -eq 0 ]; then
    release_info "PostgreSQL15/libicu/libzstd 离线 RPM 已就绪"
    return 0
  fi
  if ! command -v curl >/dev/null 2>&1; then
    release_err "缺少 curl，无法补全 PostgreSQL15 离线 RPM"
    return 1
  fi
  _pg_ver="${PGDG_PG15_EL7_VER:-15.16-1PGDG.el7_9}"
  _pg_base="${PGDG_PG15_EL7_BASE:-https://download.postgresql.org/pub/repos/yum/15/redhat/rhel-7-x86_64}"
  release_info "下载 PostgreSQL 15 PGDG RPM -> $RPM_DIR"
  for _pkg in \
    "postgresql15-${_pg_ver}.x86_64.rpm" \
    "postgresql15-libs-${_pg_ver}.x86_64.rpm" \
    "postgresql15-server-${_pg_ver}.x86_64.rpm" \
    "postgresql15-contrib-${_pg_ver}.x86_64.rpm"
  do
    [ -s "$RPM_DIR/$_pkg" ] && continue
    curl --http1.1 -fL --retry 5 --retry-delay 2 -o "$RPM_DIR/$_pkg" "$_pg_base/$_pkg" || {
      release_err "下载失败: $_pkg"
      return 1
    }
  done
  if ! ls "$RPM_DIR"/libzstd-*.rpm >/dev/null 2>&1; then
    curl --http1.1 -fL --retry 5 -o "$RPM_DIR/libzstd-1.5.5-1.el7.x86_64.rpm" \
      "https://archives.fedoraproject.org/pub/archive/epel/7/x86_64/Packages/l/libzstd-1.5.5-1.el7.x86_64.rpm" || {
      release_err "下载失败: libzstd"
      return 1
    }
  fi
  if ! ls "$RPM_DIR"/libicu-*.rpm >/dev/null 2>&1; then
    curl --http1.1 -fL --retry 5 -o "$RPM_DIR/libicu-50.2-4.el7_7.x86_64.rpm" \
      "https://vault.centos.org/7.9.2009/updates/x86_64/Packages/libicu-50.2-4.el7_7.x86_64.rpm" || {
      release_err "下载失败: libicu"
      return 1
    }
  fi
  release_info "PostgreSQL15 离线 RPM 已写入安装包目录"
}

download_rpms_in_container() {
  if [ "$RUNTIME_TAG" = "el7" ] || [ "$RUNTIME_TAG" = "centos7" ]; then
    release_info "在 CentOS 7 (${RUNTIME_ARCH}) 容器中下载 runtime RPM ..."
    _keep_dir="${RPM_DIR}/.keep-pg15-dl.$$"
    mkdir -p "$_keep_dir"
    for _pat in postgresql15*.rpm libicu*.rpm libzstd*.rpm; do
      for _f in "$RPM_DIR"/$_pat; do
        [ -f "$_f" ] || continue
        mv "$_f" "$_keep_dir/" 2>/dev/null || true
      done
    done
    rm -f "$RPM_DIR"/*.rpm 2>/dev/null || true
    docker run --rm --platform "linux/${DOCKER_PLATFORM_ARCH}" \
      -e HTTP_PROXY= -e HTTPS_PROXY= -e ALL_PROXY= \
      -e http_proxy= -e https_proxy= -e all_proxy= \
      -v "$RPM_DIR:/out:rw" \
      centos:7 bash -lc "
        set -eu
        printf '%s\n' \
          '[base]' 'name=CentOS-7 - Base' 'baseurl=https://vault.centos.org/7.9.2009/os/x86_64/' 'gpgcheck=0' 'enabled=1' \
          '[updates]' 'name=CentOS-7 - Updates' 'baseurl=https://vault.centos.org/7.9.2009/updates/x86_64/' 'gpgcheck=0' 'enabled=1' \
          '[extras]' 'name=CentOS-7 - Extras' 'baseurl=https://vault.centos.org/7.9.2009/extras/x86_64/' 'gpgcheck=0' 'enabled=1' \
          '[epel]' 'name=EPEL7 archive' 'baseurl=https://archives.fedoraproject.org/pub/archive/epel/7/x86_64/' 'gpgcheck=0' 'enabled=1' \
          >/etc/yum.repos.d/CentOS-Base.repo
        yum -y install yum-utils createrepo curl ca-certificates >/tmp/yum-install.log 2>&1
        yumdownloader --resolve --archlist=x86_64,noarch --destdir=/out $RUNTIME_CORE_PACKAGES_EL7 >/tmp/yumdownloader.log 2>&1
        createrepo -q /out
        ls -1 /out/*.rpm 2>/dev/null | wc -l
      "
    if ls "$_keep_dir"/*.rpm >/dev/null 2>&1; then
      mv "$_keep_dir"/*.rpm "$RPM_DIR/" 2>/dev/null || true
    fi
    rmdir "$_keep_dir" 2>/dev/null || rm -rf "$_keep_dir" 2>/dev/null || true
    return 0
  fi
  release_info "在 Rocky Linux 9 (${RUNTIME_ARCH}) 容器中下载 runtime RPM ..."
  rm -f "$RPM_DIR"/*.rpm 2>/dev/null || true
  _proxy="$(resolve_build_proxy)"
  docker run --rm --platform "linux/${DOCKER_PLATFORM_ARCH}" \
    -e HTTP_PROXY="$_proxy" -e HTTPS_PROXY="$_proxy" -e ALL_PROXY= \
    -e http_proxy="$_proxy" -e https_proxy="$_proxy" -e all_proxy= \
    -v "$RPM_DIR:/out:rw" \
    rockylinux:9 bash -lc '
      set -eu
      dnf install -y dnf-plugins-core createrepo_c >/dev/null
      dnf module enable -y nodejs:22 >/dev/null 2>&1 || true
      dnf module enable -y postgresql:15 >/dev/null 2>&1 || true
      dnf module enable -y redis:7 >/dev/null 2>&1 || true
      cd /out
      dnf download --resolve --alldeps --allowerasing --exclude="*.i686" --destdir=/out \
        '"$RUNTIME_CORE_PACKAGES_EL9"'
      createrepo_c --quiet /out
      ls -1 /out/*.rpm 2>/dev/null | wc -l
    '
}

download_rpms_native() {
  release_info "本机 dnf download runtime RPM -> $RPM_DIR"
  if ! command -v dnf >/dev/null 2>&1; then
    release_err "需要 dnf（目标 RHEL 系发行版）或 Docker"
    return 1
  fi
  rm -f "$RPM_DIR"/*.rpm 2>/dev/null || true
  dnf install -y dnf-plugins-core createrepo_c >/dev/null
  dnf module enable -y nodejs:22 >/dev/null 2>&1 || true
  dnf module enable -y postgresql:15 >/dev/null 2>&1 || true
  dnf module enable -y redis:7 >/dev/null 2>&1 || true
  _arch_exclude=""
  [ "$RUNTIME_ARCH" = "x86_64" ] && _arch_exclude='--exclude=*.i686'
  # shellcheck disable=SC2086
  dnf download --resolve --alldeps --allowerasing $_arch_exclude --destdir="$RPM_DIR" \
    java-1.8.0-openjdk-headless \
    java-11-openjdk-headless \
    java-17-openjdk-headless \
    curl git nginx iproute nmap-ncat \
    python3 python3-pip python3.11 python3.11-pip \
    postgresql-server postgresql-contrib redis \
    nodejs
  createrepo_c --quiet "$RPM_DIR"
}

download_mysql_rpms_in_container() {
  if [ "$RUNTIME_TAG" = "el7" ] || [ "$RUNTIME_TAG" = "centos7" ]; then
    release_info "在 CentOS 7 (${RUNTIME_ARCH}) 容器中下载 MySQL RPM ..."
    rm -f "$MYSQL_RPM_DIR"/*.rpm 2>/dev/null || true
    docker run --rm --platform "linux/${DOCKER_PLATFORM_ARCH}" \
      -e HTTP_PROXY= -e HTTPS_PROXY= -e ALL_PROXY= \
      -e http_proxy= -e https_proxy= -e all_proxy= \
      -v "$MYSQL_RPM_DIR:/out:rw" \
      centos:7 bash -lc "
        set -eu
        printf '%s\n' \
          '[base]' 'name=CentOS-7 - Base' 'baseurl=https://vault.centos.org/7.9.2009/os/x86_64/' 'gpgcheck=0' 'enabled=1' \
          '[updates]' 'name=CentOS-7 - Updates' 'baseurl=https://vault.centos.org/7.9.2009/updates/x86_64/' 'gpgcheck=0' 'enabled=1' \
          '[extras]' 'name=CentOS-7 - Extras' 'baseurl=https://vault.centos.org/7.9.2009/extras/x86_64/' 'gpgcheck=0' 'enabled=1' \
          >/etc/yum.repos.d/CentOS-Base.repo
        yum -y install yum-utils createrepo curl ca-certificates >/tmp/yum-install.log 2>&1
        curl -fsSL https://repo.mysql.com/mysql80-community-release-el7-11.noarch.rpm -o /tmp/mysql-repo.rpm
        yum -y localinstall /tmp/mysql-repo.rpm >/tmp/mysql-repo-install.log 2>&1
        yumdownloader --resolve --archlist=x86_64,noarch --destdir=/out mysql-server >/tmp/yumdownloader.log 2>&1
        createrepo -q /out
        ls -1 /out/*.rpm 2>/dev/null | wc -l
      "
    return 0
  fi
  release_info "在 Rocky Linux 9 (${RUNTIME_ARCH}) 容器中下载 MySQL RPM ..."
  rm -f "$MYSQL_RPM_DIR"/*.rpm 2>/dev/null || true
  _proxy="$(resolve_build_proxy)"
  docker run --rm --platform "linux/${DOCKER_PLATFORM_ARCH}" \
    -e HTTP_PROXY="$_proxy" -e HTTPS_PROXY="$_proxy" -e ALL_PROXY= \
    -e http_proxy="$_proxy" -e https_proxy="$_proxy" -e all_proxy= \
    -v "$MYSQL_RPM_DIR:/out:rw" \
    rockylinux:9 bash -lc '
      set -eu
      dnf install -y dnf-plugins-core createrepo_c >/dev/null
      cd /out
      dnf download --resolve --alldeps --allowerasing --exclude="*.i686" --destdir=/out mysql-server
      createrepo_c --quiet /out
      ls -1 /out/*.rpm 2>/dev/null | wc -l
    '
}

download_mysql_rpms_native() {
  release_info "本机 dnf download MySQL RPM -> $MYSQL_RPM_DIR"
  if ! command -v dnf >/dev/null 2>&1; then
    release_err "需要 dnf（目标 RHEL 系发行版）或 Docker"
    return 1
  fi
  rm -f "$MYSQL_RPM_DIR"/*.rpm 2>/dev/null || true
  dnf install -y dnf-plugins-core createrepo_c >/dev/null
  _arch_exclude=""
  [ "$RUNTIME_ARCH" = "x86_64" ] && _arch_exclude='--exclude=*.i686'
  # shellcheck disable=SC2086
  dnf download --resolve --alldeps --allowerasing $_arch_exclude --destdir="$MYSQL_RPM_DIR" mysql-server
  createrepo_c --quiet "$MYSQL_RPM_DIR"
}

download_squid_rpms_in_container() {
  if [ "$RUNTIME_TAG" = "el7" ] || [ "$RUNTIME_TAG" = "centos7" ]; then
    release_info "在 CentOS 7 (${RUNTIME_ARCH}) 容器中下载 Squid RPM ..."
    rm -f "$SQUID_RPM_DIR"/*.rpm 2>/dev/null || true
    docker run --rm --platform "linux/${DOCKER_PLATFORM_ARCH}" \
      -e HTTP_PROXY= -e HTTPS_PROXY= -e ALL_PROXY= \
      -e http_proxy= -e https_proxy= -e all_proxy= \
      -v "$SQUID_RPM_DIR:/out:rw" \
      centos:7 bash -lc "
        set -eu
        printf '%s\n' \
          '[base]' 'name=CentOS-7 - Base' 'baseurl=https://vault.centos.org/7.9.2009/os/x86_64/' 'gpgcheck=0' 'enabled=1' \
          '[updates]' 'name=CentOS-7 - Updates' 'baseurl=https://vault.centos.org/7.9.2009/updates/x86_64/' 'gpgcheck=0' 'enabled=1' \
          '[extras]' 'name=CentOS-7 - Extras' 'baseurl=https://vault.centos.org/7.9.2009/extras/x86_64/' 'gpgcheck=0' 'enabled=1' \
          >/etc/yum.repos.d/CentOS-Base.repo
        yum -y install yum-utils createrepo curl ca-certificates >/tmp/yum-install.log 2>&1
        yumdownloader --resolve --archlist=x86_64,noarch --destdir=/out squid >/tmp/yumdownloader.log 2>&1
        createrepo -q /out
        ls -1 /out/*.rpm 2>/dev/null | wc -l
      "
    return 0
  fi
  release_info "在 Rocky Linux 9 (${RUNTIME_ARCH}) 容器中下载 Squid RPM ..."
  rm -f "$SQUID_RPM_DIR"/*.rpm 2>/dev/null || true
  _proxy="$(resolve_build_proxy)"
  docker run --rm --platform "linux/${DOCKER_PLATFORM_ARCH}" \
    -e HTTP_PROXY="$_proxy" -e HTTPS_PROXY="$_proxy" -e ALL_PROXY= \
    -e http_proxy="$_proxy" -e https_proxy="$_proxy" -e all_proxy= \
    -v "$SQUID_RPM_DIR:/out:rw" \
    rockylinux:9 bash -lc '
      set -eu
      dnf install -y dnf-plugins-core createrepo_c >/dev/null
      dnf download --resolve --alldeps --allowerasing --exclude="*.i686" --destdir=/out squid
      createrepo_c --quiet /out
      ls -1 /out/*.rpm 2>/dev/null | wc -l
    '
}

download_squid_rpms_native() {
  release_info "本机 dnf download Squid RPM -> $SQUID_RPM_DIR"
  if ! command -v dnf >/dev/null 2>&1; then
    release_err "需要 dnf（目标 RHEL 系发行版）或 Docker"
    return 1
  fi
  rm -f "$SQUID_RPM_DIR"/*.rpm 2>/dev/null || true
  dnf install -y dnf-plugins-core createrepo_c >/dev/null
  _arch_exclude=""
  [ "$RUNTIME_ARCH" = "x86_64" ] && _arch_exclude='--exclude=*.i686'
  # shellcheck disable=SC2086
  dnf download --resolve --alldeps --allowerasing $_arch_exclude --destdir="$SQUID_RPM_DIR" squid
  createrepo_c --quiet "$SQUID_RPM_DIR"
}

pack_mysql_runtime_tar() {
  if ! find "$MYSQL_RPM_DIR" -maxdepth 1 -type f \
    \( -name 'mysql-server-*.rpm' -o -name 'mysql-community-server-*.rpm' \) \
    -print -quit | grep -q .; then
    release_err "MySQL RPM 缺少 mysql-server-*.rpm 或 mysql-community-server-*.rpm"
    return 1
  fi
  tar -cf "$MYSQL_TAR" -C "$MYSQL_DIR" runtime-rpms
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$MYSQL_DIR" && sha256sum "$(basename "$MYSQL_TAR")" >checksums.sha256)
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$MYSQL_DIR" && LC_ALL=C LANG=C shasum -a 256 "$(basename "$MYSQL_TAR")" >checksums.sha256)
  else
    release_err "无法生成 MySQL 离线包 SHA256"
    return 1
  fi
  [ -s "$MYSQL_DIR/checksums.sha256" ] || {
    release_err "MySQL 离线包 SHA256 生成失败"
    return 1
  }
  release_info "MySQL 离线包: $MYSQL_TAR"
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
  dest="$UV_DIR/uv"
  if [ -x "$dest" ]; then
    if command -v docker >/dev/null 2>&1 \
      && docker run --rm --network none --platform "linux/${DOCKER_PLATFORM_ARCH}" \
        -v "$UV_DIR:/offline-uv:ro" rockylinux:9 \
        /offline-uv/uv --version >/dev/null 2>&1; then
      release_info "uv 已存在且目标架构运行正常: $dest"
      return 0
    fi
    release_info "删除无法在 Linux ${RUNTIME_ARCH} 运行的 uv: $dest"
    rm -f "$dest"
  fi
  if command -v docker >/dev/null 2>&1; then
    release_info "从官方 uv 镜像提取 Linux ${RUNTIME_ARCH} 二进制 ..."
    _uv_image="ghcr.io/astral-sh/uv:${UV_VERSION}"
    _uv_cid="$(docker create --platform "linux/${DOCKER_PLATFORM_ARCH}" "$_uv_image" 2>/dev/null || true)"
    if [ -n "$_uv_cid" ] \
      && docker cp "${_uv_cid}:/uv" "$dest" >/dev/null 2>&1; then
      docker rm "$_uv_cid" >/dev/null 2>&1 || true
      chmod 755 "$dest"
      return 0
    fi
    [ -n "${_uv_cid:-}" ] && docker rm "$_uv_cid" >/dev/null 2>&1 || true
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
  archive="$tmp/uv.tar.gz"
  curl -fL --retry 5 --retry-delay 2 --retry-all-errors "$url" -o "$archive"
  tar -xzf "$archive" -C "$tmp"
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
  if ! command -v docker >/dev/null 2>&1; then
    release_err "下载 Linux ${RUNTIME_ARCH} wheels 需要 Docker"
    return 1
  fi
  _proxy="$(resolve_build_proxy)"
  release_info "在 Linux ${RUNTIME_ARCH} 容器中下载 Python wheels ..."
  docker run --rm --platform "linux/${DOCKER_PLATFORM_ARCH}" \
    --network=host \
    -e HTTP_PROXY="$_proxy" -e HTTPS_PROXY="$_proxy" \
    -e http_proxy="$_proxy" -e https_proxy="$_proxy" \
    -v "$WHEELS_DIR:/out:rw" \
    python:3.11-slim \
    sh -lc 'python -m pip download --only-binary=:all: -d /out \
      poetry uv pip setuptools wheel virtualenv platformdirs distlib filelock'
}

download_plugin_python_wheels() {
  if [ -x "$SCRIPT_DIR/pack-plugin-python-wheels.sh" ]; then
    TARGET_ARCH="$RUNTIME_ARCH" THIRD_PARTY_DIR="$OUT_BASE" \
      sh "$SCRIPT_DIR/pack-plugin-python-wheels.sh"
    return $?
  fi
  release_err "缺少 scripts/pack-plugin-python-wheels.sh"
  return 1
}

if [ "${SKIP_RUNTIME_RPMS:-0}" != "1" ]; then
  if [ "${USE_DOCKER:-1}" = "1" ] && command -v docker >/dev/null 2>&1; then
    download_rpms_in_container || download_rpms_native || {
      release_err "runtime 离线 RPM 下载失败"
      exit 1
    }
  else
    download_rpms_native || {
      release_err "runtime 离线 RPM 下载失败"
      exit 1
    }
  fi
fi

# EL7：无论是否跳过 vault RPM 重下，都必须保证 PG15/libicu/libzstd 在安装包内
case "$RUNTIME_TAG" in
  el7|centos7|rhel7|linux7)
    ensure_postgresql15_offline_rpms || {
      release_err "PostgreSQL 15 离线 RPM 缺失，无法生成完全离线 EL7 安装包"
      exit 1
    }
    ;;
esac

if [ "${SKIP_MYSQL_RPMS:-0}" != "1" ]; then
  if [ "${USE_DOCKER:-1}" = "1" ] && command -v docker >/dev/null 2>&1; then
    download_mysql_rpms_in_container || download_mysql_rpms_native || {
      release_err "MySQL 离线 RPM 下载失败"
      exit 1
    }
  else
    download_mysql_rpms_native || {
      release_err "MySQL 离线 RPM 下载失败"
      exit 1
    }
  fi
  pack_mysql_runtime_tar || {
    release_err "MySQL 离线包不完整，拒绝生成完全离线运行环境"
    exit 1
  }
fi

if [ "${SKIP_SQUID_RPMS:-0}" != "1" ]; then
  if [ "${USE_DOCKER:-1}" = "1" ] && command -v docker >/dev/null 2>&1; then
    download_squid_rpms_in_container || download_squid_rpms_native || {
      release_err "Squid 离线 RPM 下载失败"
      exit 1
    }
  else
    download_squid_rpms_native || {
      release_err "Squid 离线 RPM 下载失败"
      exit 1
    }
  fi
fi

if [ "${OFFLINE_RPM_ONLY:-0}" = "1" ]; then
  release_info "仅构建 RPM 模式完成:"
  echo "  runtime: $(find "$RPM_DIR" -maxdepth 1 -type f -name '*.rpm' | wc -l | tr -d ' ')"
  echo "  MySQL:   $(find "$MYSQL_RPM_DIR" -maxdepth 1 -type f -name '*.rpm' | wc -l | tr -d ' ')"
  echo "  Squid:   $(find "$SQUID_RPM_DIR" -maxdepth 1 -type f -name '*.rpm' | wc -l | tr -d ' ')"
  exit 0
fi

download_weaviate || true
download_uv || true
download_python_wheels || true
download_plugin_python_wheels || {
  release_err "插件依赖 wheels 下载失败（完全断网安装插件必需）"
  exit 1
}

release_info "离线运行环境已就绪:"
_rpm_count="$(ls -1 "$RPM_DIR"/*.rpm 2>/dev/null | wc -l | tr -d ' ')"
_mysql_rpm_count="$(ls -1 "$MYSQL_RPM_DIR"/*.rpm 2>/dev/null | wc -l | tr -d ' ')"
_squid_rpm_count="$(ls -1 "$SQUID_RPM_DIR"/*.rpm 2>/dev/null | wc -l | tr -d ' ')"
echo "  RPM: ${_rpm_count:-0} 个"
echo "  MySQL RPM: ${_mysql_rpm_count:-0} 个"
echo "  Squid RPM: ${_squid_rpm_count:-0} 个"
[ "${_rpm_count:-0}" -gt 0 ] || {
  release_err "runtime RPM 为空，拒绝标记为完全离线包"
  exit 1
}
for _pattern in \
  'java-1.8.0-openjdk-headless-*.rpm' \
  'nginx-*.rpm' \
  'postgresql-server-*.rpm' \
  'postgresql-contrib-*.rpm' \
  'redis-*.rpm'; do
  if ! find "$RPM_DIR" -maxdepth 1 -type f -name "$_pattern" -print -quit | grep -q .; then
    release_err "runtime RPM 缺少: $_pattern"
    exit 1
  fi
done
case "$RUNTIME_ARCH" in
  aarch64)
    if find "$RPM_DIR" "$MYSQL_RPM_DIR" -type f -name '*.x86_64.rpm' -print -quit | grep -q .; then
      release_err "ARM 离线目录混入 x86_64 RPM"
      exit 1
    fi
    ;;
  x86_64)
    if find "$RPM_DIR" "$MYSQL_RPM_DIR" -type f -name '*.aarch64.rpm' -print -quit | grep -q .; then
      release_err "x86_64 离线目录混入 aarch64 RPM"
      exit 1
    fi
    ;;
esac
[ -x "$UV_DIR/uv" ] && ls -lh "$UV_DIR/uv"
[ -x "$WEAVIATE_DIR/weaviate" ] && ls -lh "$WEAVIATE_DIR/weaviate"
_wheel_count="$(ls "$WHEELS_DIR"/*.whl 2>/dev/null | wc -l | tr -d ' ')"
_plugin_wheel_count="$(ls "$PLUGIN_WHEELS_DIR"/*.whl 2>/dev/null | wc -l | tr -d ' ')"
echo "  Python wheels: ${_wheel_count:-0} 个"
echo "  Plugin wheels: ${_plugin_wheel_count:-0} 个"
[ "${_plugin_wheel_count:-0}" -ge 30 ] || {
  release_err "插件依赖 wheels 不足（需要 >=30）: $PLUGIN_WHEELS_DIR"
  exit 1
}
[ -x "$UV_DIR/uv" ] || {
  release_err "uv 离线二进制缺失"
  exit 1
}
[ -x "$WEAVIATE_DIR/weaviate" ] || {
  release_err "Weaviate 离线二进制缺失"
  exit 1
}
[ "${_squid_rpm_count:-0}" -gt 0 ] || {
  release_err "Squid 离线 RPM 为空"
  exit 1
}

if [ "${SKIP_OFFLINE_TRANSACTION_TEST:-0}" != "1" ]; then
  OFFLINE_ROOT="$ROOT_DIR" TARGET_ARCH="$RUNTIME_ARCH" RUNTIME_TAG="$RUNTIME_TAG" \
    sh "$SCRIPT_DIR/verify-offline-rpm-transaction.sh"
fi

printf '%s\n' "offline=1" >"$OUT_BASE/.offline-install"
printf '%s\n' "packed_at=$(release_build_time)" >>"$OUT_BASE/.offline-install"
printf '%s\n' "target_arch=$RUNTIME_ARCH" >>"$OUT_BASE/.offline-install"
printf '%s\n' "rpm_transaction_verified=1" >>"$OUT_BASE/.offline-install"
release_info "标记: third-party/.offline-install"
release_info "运行时目录: third-party/runtime-${RUNTIME_TAG}-${RUNTIME_ARCH}/rpms"
