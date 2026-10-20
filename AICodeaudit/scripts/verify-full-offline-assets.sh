#!/bin/sh
# 校验发布包包含全部已下载裸机离线依赖，而不是单目标精简包。
set -eu

ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
TP="$ROOT/third-party"
REQUIRE_GLIBC217="${REQUIRE_GLIBC217:-1}"
FAIL=0

ok() { printf '[OK] %s\n' "$*"; }
bad() { printf '[ERR] %s\n' "$*" >&2; FAIL=1; }

need_file() {
  [ -f "$TP/$1" ] && ok "$1" || bad "缺少 $1"
}

need_dir_file() {
  _glob="$1"
  if find "$TP" -path "$TP/$_glob" -type f -print -quit 2>/dev/null | grep -q .; then
    ok "$_glob"
  else
    bad "缺少 $_glob"
  fi
}

need_rpm_dir() {
  _dir="$1"
  if find "$TP/$_dir" -maxdepth 1 -type f -name '*.rpm' -print -quit 2>/dev/null | grep -q .; then
    ok "$_dir/*.rpm"
  else
    bad "缺少 $_dir/*.rpm"
  fi
}

[ -d "$TP" ] || {
  bad "缺少 third-party/"
  exit 1
}

need_rpm_dir 'runtime-el9-x86_64/rpms'
need_rpm_dir 'runtime-el9-aarch64/rpms'
need_rpm_dir 'mysql-el9-x86_64/runtime-rpms'
need_rpm_dir 'mysql-el9-aarch64/runtime-rpms'
if [ "$REQUIRE_GLIBC217" = "1" ]; then
  need_rpm_dir 'runtime-el7-x86_64/rpms'
  need_rpm_dir 'mysql-el7-x86_64/runtime-rpms'
  # CentOS7 系统 PG 9.2 不够：安装包必须带 PG15 rootfs + PGDG RPM（或至少 rootfs）
  need_file 'postgresql-rootfs/x86_64/postgres15.tar.gz'
  need_dir_file 'runtime-el7-x86_64/rpms/postgresql15-server-*.rpm'
  need_dir_file 'runtime-el7-x86_64/rpms/postgresql15-libs-*.rpm'
  need_dir_file 'runtime-el7-x86_64/rpms/libicu-*.rpm'
  need_dir_file 'runtime-el7-x86_64/rpms/libzstd-*.rpm'
fi
need_dir_file 'mysql-*/*.rpm-bundle.tar'
need_file 'codeql-linux64.zip'
need_dir_file 'jdk/*.tar.gz'
need_file 'neo4j/neo4j-community-5.26.28-unix.tar.gz'
need_file 'weaviate/x86_64/weaviate'
need_file 'weaviate/aarch64/weaviate'
need_file 'tools/uv-x86_64/uv'
need_file 'tools/uv-aarch64/uv'

if [ -f "$TP/.offline-install" ]; then
  _scope="$(awk -F= '$1=="offline_bundle_scope"{print $2; exit}' "$TP/.offline-install")"
  _arch="$(awk -F= '$1=="target_arch"{print $2; exit}' "$TP/.offline-install")"
  [ -z "$_scope" ] || [ "$_scope" = "all" ] || bad ".offline-install offline_bundle_scope 不是 all"
  [ -z "$_arch" ] || [ "$_arch" = "all" ] || bad ".offline-install target_arch 不是 all"
fi

[ "$FAIL" -eq 0 ] || exit 1
ok "全量裸机离线依赖检查通过"
