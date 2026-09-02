#!/bin/sh
# PostgreSQL 15 rootfs（CentOS7 自带 PG 9.2 无法跑 Dify/plugin-daemon）
# 支持两种布局：
#   1) alpine: /usr/local/bin/postgres + su-exec
#   2) el7/PGDG RPM: /usr/pgsql-15/bin/postgres + chroot --userspec
# 由 install-dify-baremetal.sh / start-dify.sh source

find_postgresql_rootfs_tarball() {
  _base=""
  _arch=""
  _f=""
  for _base in $(offline_bundle_roots 2>/dev/null); do
    for _arch in x86_64 aarch64 amd64 arm64; do
      for _f in \
        "$_base/postgresql-rootfs/${_arch}/postgres15.tar.gz" \
        "$_base/postgresql-rootfs/postgres15-${_arch}.tar.gz" \
        "$_base/postgresql-rootfs/postgres15.tar.gz"
      do
        [ -f "$_f" ] || continue
        printf '%s\n' "$_f"
        return 0
      done
    done
  done
  return 1
}

postgresql_rootfs_dir() {
  printf '%s\n' "${ROOT_DIR:-/opt/AICodeaudit}/postgresql/rootfs"
}

postgresql_data_dir() {
  printf '%s\n' "${ROOT_DIR:-/opt/AICodeaudit}/postgresql/data"
}

postgresql_chroot_bin() {
  if [ -x /usr/sbin/chroot ]; then
    printf '%s\n' /usr/sbin/chroot
  elif [ -x /sbin/chroot ]; then
    printf '%s\n' /sbin/chroot
  else
    printf '%s\n' chroot
  fi
}

# Resolve postgres tools inside rootfs (alpine or PGDG).
postgresql_rootfs_tool() {
  _rf="$1"
  _name="$2"
  if [ -x "$_rf/usr/pgsql-15/bin/$_name" ]; then
    printf '%s\n' "/usr/pgsql-15/bin/$_name"
  elif [ -x "$_rf/usr/local/bin/$_name" ]; then
    printf '%s\n' "/usr/local/bin/$_name"
  else
    return 1
  fi
}

# Run a command as the postgres user inside the rootfs.
postgresql_rootfs_exec() {
  _rf="$1"
  shift
  _chroot="$(postgresql_chroot_bin)"
  # Prefer userspec (works for RPM glibc rootfs without PAM su-exec).
  if "$_chroot" --help 2>&1 | grep -q -- '--userspec'; then
    "$_chroot" --userspec=26:26 "$_rf" "$@"
    return $?
  fi
  if [ -x "$_rf/usr/local/bin/su-exec" ]; then
    "$_chroot" "$_rf" /usr/local/bin/su-exec postgres "$@"
    return $?
  fi
  "$_chroot" "$_rf" "$@"
}

postgresql_rootfs_prepare_devs() {
  _rf="$1"
  mkdir -p "$_rf/dev" "$_rf/proc" "$_rf/tmp" "$_rf/run" "$_rf/dev/pts" "$_rf/dev/shm"
  # PG 监听锁文件目录（RPM 默认 unix_socket_directories=/run/postgresql）
  mkdir -p "$_rf/run/postgresql"
  chown 26:26 "$_rf/run/postgresql" 2>/dev/null || true
  chmod 775 "$_rf/run/postgresql" 2>/dev/null || true
  # postgres 还会在 /tmp 写锁文件
  chmod 1777 "$_rf/tmp" 2>/dev/null || true
  chown root:root "$_rf/tmp" 2>/dev/null || true
  # 部分 Docker Desktop 环境宿主 /dev/null 是普通文件，chroot 内需自建设备节点
  if [ ! -c "$_rf/dev/null" ]; then
    rm -f "$_rf/dev/null" 2>/dev/null || true
    mknod -m 666 "$_rf/dev/null" c 1 3 2>/dev/null || true
  fi
  [ -c "$_rf/dev/zero" ] || mknod -m 666 "$_rf/dev/zero" c 1 5 2>/dev/null || true
  [ -c "$_rf/dev/urandom" ] || mknod -m 666 "$_rf/dev/urandom" c 1 9 2>/dev/null || true
  if command -v mountpoint >/dev/null 2>&1; then
    mountpoint -q "$_rf/proc" 2>/dev/null || mount -t proc proc "$_rf/proc" 2>/dev/null || true
    mountpoint -q "$_rf/dev/shm" 2>/dev/null || mount -t tmpfs tmpfs "$_rf/dev/shm" 2>/dev/null || true
  fi
}

postgresql_rootfs_running() {
  _rf="$(postgresql_rootfs_dir)"
  _pg_ctl="$(postgresql_rootfs_tool "$_rf" pg_ctl)" || return 1
  postgresql_rootfs_exec "$_rf" "$_pg_ctl" -D /var/lib/postgresql/data status >/dev/null 2>&1
}

start_postgresql_rootfs() {
  _rf="$(postgresql_rootfs_dir)"
  _data="$(postgresql_data_dir)"
  _postgres="$(postgresql_rootfs_tool "$_rf" postgres)" || return 1
  _pg_ctl="$(postgresql_rootfs_tool "$_rf" pg_ctl)" || return 1
  postgresql_rootfs_prepare_devs "$_rf"
  mkdir -p "$_data" "$_rf/var/lib/postgresql/data"
  if command -v mountpoint >/dev/null 2>&1; then
    mountpoint -q "$_rf/var/lib/postgresql/data" 2>/dev/null \
      || mount --bind "$_data" "$_rf/var/lib/postgresql/data" 2>/dev/null || true
  fi
  if postgresql_rootfs_running; then
    return 0
  fi
  postgresql_rootfs_exec "$_rf" "$_pg_ctl" -D /var/lib/postgresql/data \
    -l /var/lib/postgresql/data/pg_log.log start >/dev/null 2>&1 || return 1
  sleep 1
  postgresql_rootfs_running
}

install_postgresql_rootfs_from_offline() {
  _tar="$(find_postgresql_rootfs_tarball 2>/dev/null || true)"
  [ -n "${_tar:-}" ] || return 1
  _rf="$(postgresql_rootfs_dir)"
  _data="$(postgresql_data_dir)"
  info "使用离线 PostgreSQL 15 rootfs: $_tar"
  # 停掉 CentOS 自带 PG 9.2，避免抢 5432
  if command -v pg_ctl >/dev/null 2>&1; then
    run_privileged su - postgres -c "pg_ctl -D /var/lib/pgsql/data stop -m fast" 2>/dev/null || true
  fi
  run_privileged pkill -f '/usr/bin/postgres' 2>/dev/null || true
  run_privileged mkdir -p "$_rf" "$_data"
  if ! postgresql_rootfs_tool "$_rf" postgres >/dev/null 2>&1; then
    run_privileged tar -xzf "$_tar" -C "$_rf"
    run_privileged find "$_rf" \( -name '._*' -o -name '.DS_Store' -o -name '__MACOSX' \) -exec rm -rf {} + 2>/dev/null || true
  fi
  # Fail-fast if offline rootfs arch mismatches host
  _bin=""
  _bin="$(postgresql_rootfs_tool "$_rf" postgres 2>/dev/null || true)"
  if [ -n "$_bin" ] && [ -f "$_rf$_bin" ]; then
    _mach="$(od -An -t x1 -j 18 -N 2 "$_rf$_bin" 2>/dev/null | tr -d ' \n')"
    _host_mach="$(uname -m 2>/dev/null || true)"
    case "$_host_mach:$_mach" in
      x86_64:3e00|amd64:3e00) ;;
      aarch64:b700|arm64:b700) ;;
      *)
        err "PostgreSQL rootfs 架构不匹配: host=$_host_mach elf=$_mach (需要 x86_64=3e00 / aarch64=b700)"
        return 1
        ;;
    esac
  fi
  postgresql_rootfs_prepare_devs "$_rf"
  # PG 接受 TimeZone=UTC 需要 zoneinfo；精简 rootfs 常缺失
  if [ ! -e "$_rf/usr/share/zoneinfo/UTC" ] && [ -d /usr/share/zoneinfo ]; then
    mkdir -p "$_rf/usr/share/zoneinfo"
    cp -a /usr/share/zoneinfo/. "$_rf/usr/share/zoneinfo/" 2>/dev/null || true
  fi
  mkdir -p "$_rf/var/lib/postgresql/data"
  if command -v mountpoint >/dev/null 2>&1; then
    mountpoint -q "$_rf/var/lib/postgresql/data" 2>/dev/null \
      || mount --bind "$_data" "$_rf/var/lib/postgresql/data" 2>/dev/null || true
  fi
  if [ ! -f "$_data/PG_VERSION" ]; then
    _initdb="$(postgresql_rootfs_tool "$_rf" initdb)" || return 1
    run_privileged chown -R 26:26 "$_data" 2>/dev/null || true
    postgresql_rootfs_exec "$_rf" "$_initdb" -D /var/lib/postgresql/data -E UTF8 --locale=C \
      || return 1
    {
      echo "listen_addresses = '127.0.0.1'"
      echo "port = 5432"
    } >>"$_data/postgresql.conf"
    cat >"$_data/pg_hba.conf" <<'EOF'
local all all trust
host all all 127.0.0.1/32 md5
host all all ::1/128 md5
EOF
  fi
  start_postgresql_rootfs || return 1
  if ! wait_port 5432 "PostgreSQL15" 30; then
    err "PostgreSQL 15 rootfs 未监听 5432"
    return 1
  fi
  info "PostgreSQL 15 rootfs 已就绪 (5432)"
  return 0
}

postgresql_rootfs_psql() {
  _rf="$(postgresql_rootfs_dir)"
  _psql="$(postgresql_rootfs_tool "$_rf" psql)" || return 1
  postgresql_rootfs_exec "$_rf" "$_psql" "$@"
}

postgresql_rootfs_createdb() {
  _rf="$(postgresql_rootfs_dir)"
  _createdb="$(postgresql_rootfs_tool "$_rf" createdb)" || return 1
  postgresql_rootfs_exec "$_rf" "$_createdb" "$@"
}

# 当系统 PostgreSQL < 10（无 CREATE INDEX IF NOT EXISTS）时必须用 rootfs
postgresql_needs_rootfs_upgrade() {
  _ver=""
  if command -v psql >/dev/null 2>&1; then
    _ver="$(psql --version 2>/dev/null | sed -n 's/.* \([0-9][0-9]*\)\..*/\1/p' | head -1)"
  fi
  case "${_ver:-0}" in
    ''|*[!0-9]*) return 0 ;;
    *) [ "$_ver" -lt 10 ] ;;
  esac
}
