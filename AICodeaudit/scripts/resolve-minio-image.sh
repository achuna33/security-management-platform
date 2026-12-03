#!/bin/sh
# 解析 minio/minio:latest 当前对应的发行 tag（RELEASE.<时间戳>Z），并在本机重打该 tag。
# 输出固定镜像引用（如 minio/minio:RELEASE.2025-04-22T22-12-26Z），由
# pack-docker-release.sh（写入 MANIFEST.txt）与 pack-images-release.sh（pull + save）共用，
# 保证发布包内的 MinIO 版本固定、离线包可复现。
#
# 镜像二进制的 version 字符串与 Docker Hub 上的发行 tag 同名（MinIO 发布约定）。
# 解析失败时输出源引用并告警（退回跟随 latest），不中断发布。
#
# 环境变量：MINIO_SOURCE_IMAGE（缺省 minio/minio:latest）
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

SRC="${MINIO_SOURCE_IMAGE:-minio/minio:latest}"

command -v docker >/dev/null 2>&1 || { release_err "需要 docker"; exit 1; }

docker pull "$SRC" >/dev/null || { release_err "拉取失败: $SRC"; exit 1; }

ver="$(docker run --rm --entrypoint minio "$SRC" --version 2>/dev/null || true)"
rel="$(printf '%s\n' "$ver" \
  | sed -nE 's/.*(RELEASE\.[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}Z).*/\1/p' \
  | head -n1)"

if [ -z "$rel" ]; then
  release_err "警告：无法从 ${SRC} 解析 MinIO 发行版本（输出：${ver:-空}），沿用 ${SRC}"
  printf '%s\n' "$SRC"
  exit 0
fi

# 去掉 tag 部分，得到仓库名（minio/minio）
name="$(printf '%s' "$SRC" | sed -E 's/:[^/]*$//')"
docker tag "$SRC" "${name}:${rel}"
printf '%s\n' "${name}:${rel}"
