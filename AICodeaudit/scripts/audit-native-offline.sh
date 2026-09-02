#!/bin/sh
# 静态与护栏自检：保证默认发布安装路径不会下载远程依赖。
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
INSTALL_DIR="$ROOT/install/native"
FAIL=0

ok() { printf '[OK] %s\n' "$*"; }
bad() { printf '[ERR] %s\n' "$*" >&2; FAIL=1; }

for _file in \
  "$INSTALL_DIR/install.sh" \
  "$INSTALL_DIR/install-runtime.sh" \
  "$INSTALL_DIR/install-deps-baremetal.sh" \
  "$INSTALL_DIR/install-dify-baremetal.sh" \
  "$INSTALL_DIR/start-dify.sh" \
  "$INSTALL_DIR/lib/services.sh" \
  "$INSTALL_DIR/lib/dify-public-host.sh" \
  "$INSTALL_DIR/lib/offline-packages.sh" \
  "$INSTALL_DIR/lib/offline-network-guard.sh"; do
  sh -n "$_file" || bad "Shell 语法错误: $_file"
done

grep -q 'RELEASE_LAYOUT.*-eq 1' "$INSTALL_DIR/install.sh" \
  && grep -q 'export AICODEAUDIT_OFFLINE=1' "$INSTALL_DIR/install.sh" \
  || bad "发布包未默认启用 AICODEAUDIT_OFFLINE=1"

for _file in install-runtime.sh install-deps-baremetal.sh install-dify-baremetal.sh; do
  grep -q 'offline-network-guard.sh' "$INSTALL_DIR/$_file" \
    || bad "$_file 未启用离线网络护栏"
done

if grep -R -n 'yum localinstall' "$INSTALL_DIR" --include='*.sh' >/dev/null 2>&1; then
  bad "存在未显式禁用仓库的 yum localinstall"
fi

if grep -R -n -- '--nodeps' "$INSTALL_DIR" --include='*.sh' >/dev/null 2>&1; then
  bad "安装脚本仍使用 rpm --nodeps，可能制造依赖断裂的假成功"
fi

grep -q "yum --disablerepo='\\*' localinstall" "$INSTALL_DIR/lib/offline-packages.sh" \
  || bad "yum 本地 RPM 安装未禁用全部仓库"

if grep -q 'pnpm start' "$INSTALL_DIR/start-dify.sh"; then
  bad "Dify Web 启动仍依赖 pnpm"
fi
grep -q 'node ./server.js' "$INSTALL_DIR/start-dify.sh" \
  || bad "Dify Web 未直接使用预构建 Node 服务"

grep -q 'dify-public-host.sh' "$INSTALL_DIR/start-dify.sh" \
  || bad "Dify 启动脚本未使用统一公网地址解析"
grep -q 'dify-public-host.sh' "$INSTALL_DIR/install-dify-baremetal.sh" \
  || bad "Dify 安装脚本未使用统一公网地址解析"
grep -q '100.100.100.200/latest/meta-data' "$INSTALL_DIR/lib/offline-network-guard.sh" \
  && grep -q '169.254.169.254/latest/meta-data' "$INSTALL_DIR/lib/offline-network-guard.sh" \
  || bad "离线网络护栏未显式限制云 metadata 白名单"

_guard_source="$INSTALL_DIR/lib/offline-network-guard.sh"
_tmp="${TMPDIR:-/tmp}/aicodeaudit-offline-guard.$$"
mkdir -p "$_tmp"
trap 'rm -rf "$_tmp"' EXIT
AICODEAUDIT_OFFLINE=1
INSTALL_DIR="$_tmp"
export AICODEAUDIT_OFFLINE INSTALL_DIR
aicodeaudit_offline_install() { return 0; }
. "$_guard_source"
enable_offline_network_guard
guard_dir="${AICODEAUDIT_OFFLINE_GUARD_DIR:-}"
if [ -z "$guard_dir" ]; then
  bad "未生成离线护栏目录"
  exit 1
fi
set +e
"$guard_dir/curl" https://example.invalid >/dev/null 2>&1
_curl_rc=$?
"$guard_dir/corepack" prepare pnpm@10 --activate >/dev/null 2>&1
_corepack_rc=$?
"$guard_dir/yum" install neo4j >/dev/null 2>&1
_yum_rc=$?
set -e
[ "$_curl_rc" -eq 97 ] || bad "护栏未阻止远程 curl"
[ "$_corepack_rc" -eq 97 ] || bad "护栏未阻止 corepack prepare"
[ "$_yum_rc" -eq 97 ] || bad "护栏未阻止未禁用仓库的 yum install"

[ "$FAIL" -eq 0 ] || exit 1
ok "默认离线模式、下载护栏和关键安装路径检查通过"
