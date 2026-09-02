#!/bin/sh
# 构建并打包 native + docker 两个 GitHub Release 附件（含 Dify 离线包）
set -eu
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

# 先确保 third-party/dify-offline-*.tar.gz 存在（可 SKIP_DIFY_OFFLINE=1 跳过）
if [ "${SKIP_DIFY_OFFLINE:-0}" != "1" ]; then
  sh "$SCRIPT_DIR/pack-dify-offline.sh"
fi

sh "$SCRIPT_DIR/pack-native-release.sh"
sh "$SCRIPT_DIR/pack-docker-release.sh"
release_info "全部制品位于 Releases/dist/"
