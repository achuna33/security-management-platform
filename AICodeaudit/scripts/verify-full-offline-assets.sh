#!/bin/sh
# 校验发布包包含全部已下载裸机离线依赖，而不是单目标精简包。
set -eu

ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
TP="$ROOT/third-party"
DIFY_VERSION="${DIFY_VERSION:-1.11.4}"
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

need_dify_prebuilt_arch() {
  _arch="$1"
  _file="dify-offline-${DIFY_VERSION}-${_arch}.tar.gz"
  _path="$TP/$_file"
  if [ ! -f "$_path" ]; then
    bad "缺少 $_file"
    return
  fi
  _list="$(tar -tzf "$_path" 2>/dev/null || true)"
  if [ -z "$_list" ]; then
    bad "Dify 离线包损坏或不可读: $_file"
    return
  fi
  _marker="$(printf '%s\n' "$_list" | grep '/\.aicodeaudit-dify-arch$' | head -n1 || true)"
  if [ -z "$_marker" ]; then
    bad "Dify 离线包缺少架构标记: $_file"
    return
  fi
  _actual="$(tar -xOf "$_path" "$_marker" 2>/dev/null | head -n1 | tr -d '\r' || true)"
  if [ "$_actual" != "$_arch" ]; then
    bad "Dify 离线包架构不匹配: $_file marker=${_actual:-missing}"
    return
  fi
  printf '%s\n' "$_list" | grep -q '/\.aicodeaudit-dify-deps-ready$' \
    || { bad "Dify 离线包未预构建依赖: $_file"; return; }
  printf '%s\n' "$_list" | grep -q '/api/\.venv/bin/python$' \
    || { bad "Dify 离线包缺少 api/.venv: $_file"; return; }
  printf '%s\n' "$_list" | grep -q '/web/server\.js$' \
    || { bad "Dify 离线包缺少 web/server.js: $_file"; return; }
  printf '%s\n' "$_list" | grep -Eq '/web/\.next/static(/|$)' \
    || { bad "Dify 离线包缺少 web/.next/static: $_file"; return; }
  ok "$_file"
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
need_file 'dify-rootfs/x86_64/api.tar.gz'
need_file 'dify-rootfs/x86_64/web.tar.gz'
need_file 'dify-rootfs/x86_64/plugin-daemon.tar.gz'
need_file 'dify-rootfs/aarch64/api.tar.gz'
need_file 'dify-rootfs/aarch64/web.tar.gz'
need_file 'dify-rootfs/aarch64/plugin-daemon.tar.gz'
if ! find "$TP/dify-rootfs" -type f -name '*.tar.gz' -print -quit 2>/dev/null | grep -q .; then
  need_dify_prebuilt_arch 'x86_64'
  need_dify_prebuilt_arch 'aarch64'
fi
need_file 'codeql-linux64.zip'
need_dir_file 'jdk/*.tar.gz'
need_file 'neo4j/neo4j-community-5.26.28-unix.tar.gz'
need_file 'dify-sandbox/x86_64/dify-sandbox'
need_file 'dify-sandbox/x86_64/rootfs.tar.gz'
need_file 'dify-sandbox/aarch64/dify-sandbox'
need_file 'dify-sandbox/aarch64/rootfs.tar.gz'
need_file 'weaviate/x86_64/weaviate'
need_file 'weaviate/aarch64/weaviate'
need_rpm_dir 'squid/x86_64'
need_rpm_dir 'squid/aarch64'
need_file 'tools/uv-x86_64/uv'
need_file 'tools/uv-aarch64/uv'
need_dir_file 'python-wheels-plugins-x86_64/*.whl'
need_file 'plugin-python-requirements/requirements.txt'
# aarch64 插件 wheels：有对应 rootfs 时要求齐全
if [ -f "$TP/dify-rootfs/aarch64/plugin-daemon.tar.gz" ]; then
  need_dir_file 'python-wheels-plugins-aarch64/*.whl'
fi

if [ -f "$TP/.offline-install" ]; then
  _scope="$(awk -F= '$1=="offline_bundle_scope"{print $2; exit}' "$TP/.offline-install")"
  _arch="$(awk -F= '$1=="target_arch"{print $2; exit}' "$TP/.offline-install")"
  [ -z "$_scope" ] || [ "$_scope" = "all" ] || bad ".offline-install offline_bundle_scope 不是 all"
  [ -z "$_arch" ] || [ "$_arch" = "all" ] || bad ".offline-install target_arch 不是 all"
fi

[ "$FAIL" -eq 0 ] || exit 1
ok "全量裸机离线依赖检查通过"
