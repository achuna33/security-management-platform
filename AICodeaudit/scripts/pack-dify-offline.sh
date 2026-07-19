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
OUT_DIR="${THIRD_PARTY_DIR:-$ROOT_DIR/third-party}"
PKG_NAME="dify-offline-${DIFY_VERSION}"
ARCHIVE="$OUT_DIR/${PKG_NAME}.tar.gz"
SRC_DIR="${DIFY_OFFLINE_SRC:-}"

mkdir -p "$OUT_DIR"

if [ "${FORCE_REPACK:-0}" != "1" ] && [ "${BUILD_OFFLINE_DEPS:-0}" != "1" ] && [ -f "$ARCHIVE" ]; then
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
    _rsync_excludes="--exclude '.git' --exclude '__pycache__' --exclude '.DS_Store' --exclude '._*' --exclude '__MACOSX'"
    if [ "${BUILD_OFFLINE_DEPS:-0}" != "1" ]; then
      _rsync_excludes="$_rsync_excludes --exclude 'node_modules' --exclude 'web/node_modules' \
        --exclude 'web/.next' --exclude 'api/.venv'"
    fi
    # shellcheck disable=SC2086
    rsync -a $_rsync_excludes "$SRC_DIR"/ "$STAGE"/
  else
    cp -R "$SRC_DIR"/. "$STAGE"/
    rm -rf "$STAGE/.git" 2>/dev/null || true
    if [ "${BUILD_OFFLINE_DEPS:-0}" != "1" ]; then
      rm -rf "$STAGE/node_modules" "$STAGE/web/node_modules" \
        "$STAGE/web/.next" "$STAGE/api/.venv" 2>/dev/null || true
    fi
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

find "$STAGE" \( -name '.DS_Store' -o -name '._*' -o -name '__MACOSX' \) -exec rm -rf {} + 2>/dev/null || true

# 可选：预构建 Dify Python/Node 依赖（完全离线安装必需）
# 在有网络的 Linux x86_64 构建机上执行：BUILD_OFFLINE_DEPS=1 sh scripts/pack-dify-offline.sh
build_dify_offline_deps() {
  _stage="$1"
  if [ "${BUILD_OFFLINE_DEPS:-0}" != "1" ]; then
    return 0
  fi
  release_info "预构建 Dify 依赖（uv sync + pnpm build，需网络）..."
  _py=""
  for _c in python3.12 python3.11 python3; do
    if command -v "$_c" >/dev/null 2>&1 \
      && "$_c" -c 'import sys; raise SystemExit(0 if (3,11) <= sys.version_info < (3,13) else 1)' 2>/dev/null; then
      _py="$_c"
      break
    fi
  done
  if [ -z "$_py" ]; then
    release_err "预构建需要 Python 3.11–3.12"
    return 1
  fi
  if ! command -v uv >/dev/null 2>&1; then
    "$_py" -m pip install -U uv 2>/dev/null \
      || { release_err "需要 uv: pip install uv"; return 1; }
  fi
  if ! command -v node >/dev/null 2>&1 || ! node -e 'process.exit(parseInt(process.version.slice(1))>=22?0:1)' 2>/dev/null; then
    release_err "预构建需要 Node.js 22+"
    return 1
  fi
  if ! command -v pnpm >/dev/null 2>&1; then
    npm install -g pnpm@10 2>/dev/null || corepack enable 2>/dev/null || true
  fi
  command -v pnpm >/dev/null 2>&1 || { release_err "需要 pnpm"; return 1; }

  if [ -f "$_stage/api/uv.lock" ]; then
    release_info "  uv sync (api) ..."
    _ok=0
    for _try in 1 2 3 4 5; do
      if (cd "$_stage/api" && env \
        UV_INDEX_URL="${UV_INDEX_URL:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
        UV_HTTP_TIMEOUT="${UV_HTTP_TIMEOUT:-120}" \
        uv sync --no-dev --python "$_py"); then
        _ok=1
        break
      fi
      release_info "  uv sync 重试 ${_try}/5 ..."
      sleep 5
    done
    [ "$_ok" = "1" ] || return 1
  elif [ -f "$_stage/api/poetry.lock" ] && command -v poetry >/dev/null 2>&1; then
    release_info "  poetry install (api) ..."
    (cd "$_stage/api" && poetry env use "$_py" && poetry install --no-root --no-interaction) || return 1
  else
    release_err "缺少 api/uv.lock 或 poetry.lock"
    return 1
  fi

  if [ -d "$_stage/web" ]; then
    release_info "  pnpm install + build (web) ..."
    _ok=0
    for _try in 1 2 3 4 5; do
      if (cd "$_stage/web" && pnpm config set registry "${NPM_REGISTRY:-https://registry.npmmirror.com}" && CI=true pnpm install --frozen-lockfile && CI=true pnpm build); then
        _ok=1
        break
      fi
      release_info "  pnpm install/build 重试 ${_try}/5 ..."
      sleep 5
    done
    [ "$_ok" = "1" ] || return 1
  fi

  printf '%s\n' "deps=prebuilt" >"$_stage/.aicodeaudit-dify-deps-ready"
  printf 'python=%s\n' "$_py" >>"$_stage/.aicodeaudit-dify-deps-ready"
  printf '%s\n' "packed_at=$(release_build_time)" >>"$_stage/.aicodeaudit-dify-deps-ready"
  release_info "Dify 依赖预构建完成"
  return 0
}

build_dify_offline_deps "$STAGE" || {
  if [ "${BUILD_OFFLINE_DEPS:-0}" = "1" ]; then
    exit 1
  fi
}

find "$STAGE" \( -name '.DS_Store' -o -name '._*' -o -name '__MACOSX' \) -exec rm -rf {} + 2>/dev/null || true

# 记录版本元数据，便于安装脚本识别
printf '%s\n' "$DIFY_VERSION" >"$STAGE/.aicodeaudit-dify-version"
cat >"$STAGE/OFFLINE-README.txt" <<EOF
AICodeaudit Dify 离线源码包
version=${DIFY_VERSION}
packed_at=$(release_build_time)
deps_prebuilt=${BUILD_OFFLINE_DEPS:-0}

安装脚本会优先使用本包，无需访问 GitHub。
BUILD_OFFLINE_DEPS=1 时含预构建 .venv / node_modules / web 构建产物，目标机无需 PyPI/npm。
EOF

release_info "压缩 -> $ARCHIVE"
rm -f "$ARCHIVE" "${ARCHIVE}.sha256"
COPYFILE_DISABLE=1 tar -czf "$ARCHIVE" -C "$TMP" "$PKG_NAME"
if tar -tzf "$ARCHIVE" 2>/dev/null | grep -Eq '(^|/)(\.DS_Store|\._[^/]*|__MACOSX)(/|$)'; then
  release_err "Dify 离线包仍包含 macOS 元数据，拒绝发布: $ARCHIVE"
  rm -f "$ARCHIVE"
  exit 1
fi
write_sha256_file "$ARCHIVE"

release_info "完成: $ARCHIVE"
ls -lh "$ARCHIVE" "${ARCHIVE}.sha256"
