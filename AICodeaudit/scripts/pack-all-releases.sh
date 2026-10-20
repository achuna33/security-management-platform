#!/bin/sh
# 构建并打包 native + docker 两个 GitHub Release 附件
set -eu
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

sh "$SCRIPT_DIR/pack-native-release.sh"
sh "$SCRIPT_DIR/pack-docker-release.sh"
release_info "全部制品位于 Releases/dist/"
