#!/bin/sh
# 一键本地打包全部 GitHub Release 附件（后端程序 + 引擎程序）→ Releases/dist/
#
#   sh scripts/pack-all-releases.sh                  # 后端程序：native 包 + Docker 安装包
#   PACK_ENGINES=1 sh scripts/pack-all-releases.sh   # 另打引擎包（需 JDK 17 / Go / Node / PHP+composer / .NET 8 SDK）
#   PACK_IMAGES=1 sh scripts/pack-all-releases.sh    # 另导出两个镜像包（需 Docker）
#
# 环境变量原样传给各子脚本（RELEASE_VERSION / MINIO_IMAGE / GZIP_LEVEL / STRICT ...）。
# CI 不走本脚本：release.yml 把各步拆到两个 job（见 docs/github-releases-design.md §7）。
set -eu
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

sh "$SCRIPT_DIR/pack-native-release.sh"
# native 包已完成 后端 + 前端 + 漏洞运营 的构建，Docker 安装包只需打包脚本与 compose
SKIP_BUILD=1 sh "$SCRIPT_DIR/pack-docker-release.sh"

if [ "${PACK_ENGINES:-0}" = "1" ]; then
  # engine-dist 的包版本须与 pack-engines-release.sh 的期望一致
  ENGINE_DIST_VERSION="${ENGINE_DIST_VERSION:-$(resolve_release_version)}" STRICT="${STRICT:-1}" \
    sh "$SCRIPT_DIR/pack-engine-dist.sh"
  sh "$SCRIPT_DIR/pack-engines-release.sh"
fi

if [ "${PACK_IMAGES:-0}" = "1" ]; then
  bash "$SCRIPT_DIR/pack-images-release.sh"
fi

release_info "全部制品位于 Releases/dist/"
