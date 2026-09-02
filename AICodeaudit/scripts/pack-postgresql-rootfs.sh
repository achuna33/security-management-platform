#!/bin/sh
# 导出 PostgreSQL 15 alpine rootfs，供 CentOS7 等 glibc 老系统用 chroot 运行（替代系统 PG 9.2）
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

PG_ARCH="$(normalize_arch)"
case "$PG_ARCH" in
  x86_64) DOCKER_PLATFORM=linux/amd64 ;;
  aarch64) DOCKER_PLATFORM=linux/arm64 ;;
  *) release_err "不支持的 PostgreSQL rootfs 架构: $PG_ARCH"; exit 1 ;;
esac

OUT_DIR="${THIRD_PARTY_DIR:-$ROOT_DIR/third-party}/postgresql-rootfs/${PG_ARCH}"
mkdir -p "$OUT_DIR"
IMAGE="${POSTGRES_IMAGE:-postgres:15-alpine}"
DEST="$OUT_DIR/postgres15.tar.gz"
RPM_DIR="${THIRD_PARTY_DIR:-$ROOT_DIR/third-party}/runtime-el7-${PG_ARCH}/rpms"

verify_pg_rootfs_arch() {
  _tarball="$1"
  _tmp_check="$(mktemp -d "${TMPDIR:-/tmp}/pg-archcheck.XXXXXX")"
  # 优先真实二进制（pgsql-15）；alpine 镜像则为 usr/local/bin/postgres
  # macOS tar 对缺失成员也可能返回 0，因此以解压结果为准而非 exit code
  tar -xzf "$_tarball" -C "$_tmp_check" \
    ./usr/pgsql-15/bin/postgres usr/pgsql-15/bin/postgres \
    ./usr/local/bin/postgres usr/local/bin/postgres \
    2>/dev/null || true
  _bin="$(find "$_tmp_check" \( -path '*/usr/pgsql-15/bin/postgres' -o -path '*/usr/local/bin/postgres' \) \
    ! -type d 2>/dev/null | head -n1)"
  # 解析符号链接到真实 ELF
  _guard=0
  while [ -n "$_bin" ] && [ -L "$_bin" ] && [ "$_guard" -lt 8 ]; do
    _target="$(readlink "$_bin" 2>/dev/null || true)"
    [ -n "$_target" ] || break
    case "$_target" in
      /*) _bin="$_tmp_check$_target" ;;
      *) _bin="$(cd "$(dirname "$_bin")" && pwd)/$_target" ;;
    esac
    _guard=$((_guard + 1))
  done
  if [ -z "$_bin" ] || [ ! -e "$_bin" ]; then
    rm -rf "$_tmp_check"
    release_err "PostgreSQL rootfs 缺少 postgres 二进制，无法校验架构"
    return 1
  fi
  _mach="$(od -An -t x1 -j 18 -N 2 "$_bin" 2>/dev/null | tr -d ' \n')"
  rm -rf "$_tmp_check"
  case "$PG_ARCH:$_mach" in
    x86_64:3e00)
      release_info "PostgreSQL rootfs 架构校验通过: $PG_ARCH (elf=$_mach)"
      return 0
      ;;
    aarch64:b700)
      release_info "PostgreSQL rootfs 架构校验通过: $PG_ARCH (elf=$_mach)"
      return 0
      ;;
    *)
      release_err "PostgreSQL rootfs 架构不匹配: want=$PG_ARCH elf_machine=$_mach"
      return 1
      ;;
  esac
}

# 已有且架构正确：直接复用（避免 FORCE 重拉 alpine 覆盖已验证的 PGDG rootfs）
if [ "${FORCE_REPACK:-0}" != "1" ] && [ -s "$DEST" ] && verify_pg_rootfs_arch "$DEST"; then
  release_info "PostgreSQL rootfs 已存在且架构正确: $DEST"
  [ -f "${DEST}.sha256" ] || write_sha256_file "$DEST"
  exit 0
fi
if [ "${FORCE_REPACK:-0}" = "1" ] && [ -s "$DEST" ] && verify_pg_rootfs_arch "$DEST"; then
  release_info "PostgreSQL rootfs 已校验通过，跳过重打: $DEST"
  [ -f "${DEST}.sha256" ] || write_sha256_file "$DEST"
  exit 0
fi

# 优先：用已打入安装包的 PGDG RPM 在 centos:7 容器内拼 rootfs（不依赖 docker hub postgres 镜像）
build_rootfs_from_pgdg_rpms() {
  [ "$PG_ARCH" = "x86_64" ] || return 1
  ls "$RPM_DIR"/postgresql15-server-*.rpm >/dev/null 2>&1 || return 1
  ls "$RPM_DIR"/postgresql15-libs-*.rpm >/dev/null 2>&1 || return 1
  command -v docker >/dev/null 2>&1 || return 1
  release_info "用离线 PGDG RPM 生成 PostgreSQL 15 rootfs ..."
  _tmp="${DEST}.tmp.$$"
  docker run --rm --platform "$DOCKER_PLATFORM" \
    -v "$RPM_DIR:/rpms:ro" \
    -v "$(dirname "$_tmp"):/out:rw" \
    centos:7 bash -lc '
      set -eu
      mkdir -p /rootfs
      rpm --root /rootfs --initdb
      yum -y --installroot=/rootfs --releasever=7 \
        --setopt=tsflags=nodocs --setopt=override_install_langs=en_US.UTF-8 \
        install bash glibc-common coreutils shadow-utils which \
        >/tmp/base-install.log 2>&1 || true
      rpm --root /rootfs -Uvh --nodeps /rpms/libicu-*.rpm /rpms/libzstd-*.rpm \
        /rpms/postgresql15-libs-*.rpm /rpms/postgresql15-*.rpm \
        /rpms/postgresql15-server-*.rpm /rpms/postgresql15-contrib-*.rpm \
        >/tmp/pg-install.log 2>&1
      # 精简：去掉 yum 缓存
      rm -rf /rootfs/var/cache/yum /rootfs/var/lib/yum /rootfs/usr/share/doc \
        /rootfs/usr/share/man /rootfs/usr/share/info 2>/dev/null || true
      # chroot 入口兼容：提供 su-exec 或依赖 chroot --userspec
      if [ ! -x /rootfs/sbin/su-exec ] && [ ! -x /rootfs/usr/local/bin/su-exec ]; then
        printf "%s\n" "#!/bin/sh" "exec su -s /bin/sh \"\$@\"" >/rootfs/usr/local/bin/su-exec
        chmod +x /rootfs/usr/local/bin/su-exec
        mkdir -p /rootfs/sbin
        ln -sf ../usr/local/bin/su-exec /rootfs/sbin/su-exec 2>/dev/null || true
      fi
      test -x /rootfs/usr/pgsql-15/bin/postgres
      tar -C /rootfs -czf /out/'"$(basename "$_tmp")"' .
    ' || {
    rm -f "$_tmp"
    return 1
  }
  if ! verify_pg_rootfs_arch "$_tmp"; then
    rm -f "$_tmp"
    return 1
  fi
  mv "$_tmp" "$DEST"
  write_sha256_file "$DEST"
  release_info "PostgreSQL rootfs（PGDG）已就绪: $DEST"
  return 0
}

if build_rootfs_from_pgdg_rpms; then
  ls -lh "$DEST" "${DEST}.sha256"
  exit 0
fi

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  release_info "拉取镜像: $IMAGE ($DOCKER_PLATFORM)"
  docker pull --platform "$DOCKER_PLATFORM" "$IMAGE"
fi

_tmp="${DEST}.tmp.$$"
_cid="$(docker create --platform "$DOCKER_PLATFORM" "$IMAGE")"
trap 'docker rm "$_cid" >/dev/null 2>&1 || true; rm -f "$_tmp" 2>/dev/null || true' EXIT INT TERM
release_info "导出 PostgreSQL rootfs <- $IMAGE"
docker export "$_cid" | gzip -1 >"$_tmp"
docker rm "$_cid" >/dev/null
trap - EXIT INT TERM
if ! verify_pg_rootfs_arch "$_tmp"; then
  rm -f "$_tmp"
  exit 1
fi
release_info "PostgreSQL rootfs 架构校验通过: $PG_ARCH"

mv "$_tmp" "$DEST"
write_sha256_file "$DEST"
ls -lh "$DEST" "${DEST}.sha256"
release_info "PostgreSQL rootfs 已就绪: $OUT_DIR"
