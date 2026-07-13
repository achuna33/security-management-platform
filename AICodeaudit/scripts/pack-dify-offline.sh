#!/bin/sh
# 打包 Dify 离线源码包 -> third-party/dify-offline-<version>.tar.gz
# 供 native / docker 安装脚本离线优先使用（无需访问 GitHub）
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

ROOT_DIR="$(release_root_dir)"
cd "$ROOT_DIR"

read_dify_version() {
  if [ -n "${DIFY_VERSION:-}" ]; then
    printf '%s\n' "$DIFY_VERSION"
    return
  fi
  if [ -f "$ROOT_DIR/.env.example" ]; then
    ver="$(grep -E '^[[:space:]]*DIFY_VERSION=' "$ROOT_DIR/.env.example" 2>/dev/null | tail -n1 \
      | sed -E 's/^[[:space:]]*DIFY_VERSION=//' | tr -d '\r' | sed -E 's/^["'\'']|["'\'']$//g')"
    if [ -n "$ver" ]; then
      printf '%s\n' "$ver"
      return
    fi
  fi
  printf '%s\n' "1.11.4"
}

DIFY_VERSION="$(read_dify_version)"
DIFY_REPO="${DIFY_REPO:-https://github.com/langgenius/dify.git}"
OUT_DIR="$ROOT_DIR/third-party"
PKG_NAME="dify-offline-${DIFY_VERSION}"
ARCHIVE="$OUT_DIR/${PKG_NAME}.tar.gz"
SRC_DIR="${DIFY_OFFLINE_SRC:-}"

mkdir -p "$OUT_DIR"

if [ "${FORCE_REPACK:-0}" != "1" ] && [ -f "$ARCHIVE" ]; then
  release_info "已存在离线包，跳过下载: $ARCHIVE"
  release_info "如需重建请执行: FORCE_REPACK=1 sh scripts/pack-dify-offline.sh"
  write_sha256_file "$ARCHIVE"
  ls -lh "$ARCHIVE" "${ARCHIVE}.sha256"
  exit 0
fi

if ! command -v git >/dev/null 2>&1; then
  release_err "需要 git 以拉取 Dify 源码"
  exit 1
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/pack-dify-offline.XXXXXX")"
# shellcheck disable=SC2064
trap 'rm -rf "$TMP"' EXIT

STAGE="$TMP/$PKG_NAME"
mkdir -p "$STAGE"

if [ -n "$SRC_DIR" ] && [ -d "$SRC_DIR/api" ]; then
  release_info "使用本地 Dify 源码: $SRC_DIR"
  # 复制时排除体积大的构建产物与 .git
  if command -v rsync >/dev/null 2>&1; then
    rsync -a \
      --exclude '.git' \
      --exclude 'node_modules' \
      --exclude 'web/node_modules' \
      --exclude 'web/.next' \
      --exclude 'api/.venv' \
      --exclude '__pycache__' \
      "$SRC_DIR"/ "$STAGE"/
  else
    cp -R "$SRC_DIR"/. "$STAGE"/
    rm -rf "$STAGE/.git" "$STAGE/node_modules" "$STAGE/web/node_modules" \
      "$STAGE/web/.next" "$STAGE/api/.venv" 2>/dev/null || true
  fi
else
  release_info "获取官方 Dify ${DIFY_VERSION} ..."
  fetched=0
  # 优先 curl 下载 tag 源码包（国内镜像更稳），失败再 git clone
  if command -v curl >/dev/null 2>&1; then
    for url in \
      "https://ghproxy.net/https://github.com/langgenius/dify/archive/refs/tags/${DIFY_VERSION}.tar.gz" \
      "https://codeload.github.com/langgenius/dify/tar.gz/refs/tags/${DIFY_VERSION}" \
      "https://github.com/langgenius/dify/archive/refs/tags/${DIFY_VERSION}.tar.gz"
    do
      release_info "尝试下载: $url"
      if curl -fsSL --http1.1 --retry 2 --retry-delay 2 -o "$TMP/dify-src.tgz" "$url" \
        && tar -tzf "$TMP/dify-src.tgz" >/dev/null 2>&1; then
        tar -xzf "$TMP/dify-src.tgz" -C "$TMP"
        src_unpacked="$(find "$TMP" -maxdepth 1 -type d -name 'dify-*' ! -name "$PKG_NAME" | head -n1)"
        if [ -n "$src_unpacked" ] && [ -d "$src_unpacked/api" ]; then
          # 将解压内容移入 STAGE（STAGE 已是空目录）
          rm -rf "$STAGE"
          mv "$src_unpacked" "$STAGE"
          fetched=1
          break
        fi
      fi
    done
  fi
  if [ "$fetched" -eq 0 ]; then
    if ! git clone --depth 1 --branch "$DIFY_VERSION" "$DIFY_REPO" "$STAGE"; then
      release_err "获取失败。可设置镜像: DIFY_REPO=https://ghproxy.net/https://github.com/langgenius/dify.git"
      release_err "或指定本地源码: DIFY_OFFLINE_SRC=/path/to/dify sh scripts/pack-dify-offline.sh"
      exit 1
    fi
    rm -rf "$STAGE/.git"
  fi
fi

if [ ! -d "$STAGE/api" ]; then
  release_err "源码无效：缺少 api/ 目录"
  exit 1
fi

# 记录版本元数据，便于安装脚本识别
printf '%s\n' "$DIFY_VERSION" >"$STAGE/.aicodeaudit-dify-version"
cat >"$STAGE/OFFLINE-README.txt" <<EOF
AICodeaudit Dify 离线源码包
version=${DIFY_VERSION}
packed_at=$(release_build_time)

安装脚本会优先使用本包，无需访问 GitHub。
EOF

release_info "压缩 -> $ARCHIVE"
rm -f "$ARCHIVE" "${ARCHIVE}.sha256"
tar -czf "$ARCHIVE" -C "$TMP" "$PKG_NAME"
write_sha256_file "$ARCHIVE"

release_info "完成: $ARCHIVE"
ls -lh "$ARCHIVE" "${ARCHIVE}.sha256"
