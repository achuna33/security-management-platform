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

normalize_dify_arch() {
  _arch="${TARGET_ARCH:-$(uname -m 2>/dev/null || true)}"
  case "$_arch" in
    x86_64|amd64) printf '%s\n' x86_64 ;;
    aarch64|arm64) printf '%s\n' aarch64 ;;
    *) printf '%s\n' "$_arch" ;;
  esac
}

DIFY_ARCH="$(normalize_dify_arch)"
case "$DIFY_ARCH" in
  x86_64|aarch64) ;;
  *)
    release_err "不支持的 Dify 目标架构: $DIFY_ARCH"
    exit 1
    ;;
esac

PKG_NAME="dify-offline-${DIFY_VERSION}-${DIFY_ARCH}"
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
    _rsync_excludes="--exclude '.git' --exclude '__pycache__' --exclude '.DS_Store' --exclude '._*' --exclude '__MACOSX' \
      --exclude 'node_modules' --exclude 'web/node_modules' --exclude 'web/.next' --exclude 'api/.venv'"
    # shellcheck disable=SC2086
    rsync -a $_rsync_excludes "$SRC_DIR"/ "$STAGE"/
  else
    cp -R "$SRC_DIR"/. "$STAGE"/
    rm -rf "$STAGE/.git" 2>/dev/null || true
    rm -rf "$STAGE/node_modules" "$STAGE/web/node_modules" \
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

find "$STAGE" \( -name '.DS_Store' -o -name '._*' -o -name '__MACOSX' \) -exec rm -rf {} + 2>/dev/null || true

normalize_dify_venv() {
  _stage="$1"
  _bin_dir="$_stage/api/.venv/bin"
  [ -d "$_bin_dir" ] || return 1

  rm -f "$_bin_dir/python" "$_bin_dir/python3" "$_bin_dir/python3.11"
  ln -s /usr/bin/python3.11 "$_bin_dir/python"
  ln -s python "$_bin_dir/python3"
  ln -s python "$_bin_dir/python3.11"

  for _script in "$_bin_dir"/*; do
    [ -f "$_script" ] || continue
    _first="$(head -n1 "$_script" 2>/dev/null || true)"
    case "$_first" in
      '#!'*'/api/.venv/bin/python'*|'#!'*'/api/.venv/bin/python'*)
        _tmp="${_script}.tmp.$$"
        {
          printf '%s\n' '#!/usr/bin/env python3.11'
          tail -n +2 "$_script"
        } >"$_tmp"
        chmod --reference="$_script" "$_tmp" 2>/dev/null || chmod +x "$_tmp"
        mv "$_tmp" "$_script"
        ;;
    esac
  done
}

record_dify_glibc_max() {
  _stage="$1"
  _versions="$TMP/dify-glibc-versions.txt"
  : >"$_versions"
  find "$_stage" -type f \( -perm -111 -o -name '*.so' -o -name '*.so.*' -o -name '*.node' \) -print 2>/dev/null \
    | while IFS= read -r _f; do
      _magic="$(dd if="$_f" bs=4 count=1 2>/dev/null | od -An -tx1 | tr -d '[:space:]' || true)"
      [ "$_magic" = "7f454c46" ] || continue
      LC_ALL=C strings "$_f" 2>/dev/null \
        | grep -o 'GLIBC_[0-9.]*' \
        | sed 's/^GLIBC_//' >>"$_versions" || true
    done
  if [ -s "$_versions" ]; then
    _max="$(sort -Vu "$_versions" | tail -n1)"
    printf '%s\n' "$_max" >"$_stage/.aicodeaudit-dify-glibc-max"
    release_info "Dify 离线包最高 GLIBC 要求: $_max"
    _allowed="${DIFY_MAX_GLIBC_ALLOWED:-2.34}"
    if [ "$(printf '%s\n%s\n' "$_max" "$_allowed" | sort -V | tail -n1)" != "$_allowed" ]; then
      release_err "Dify 离线包 GLIBC 要求过高: $_max > $_allowed"
      release_err "请使用目标系统兼容的构建镜像重新预构建，或设置 DIFY_MAX_GLIBC_ALLOWED 覆盖"
      return 1
    fi
  fi
}

build_dify_offline_deps_local() {
  _stage="$1"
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
        UV_INDEX_URL="${UV_INDEX_URL:-https://pypi.org/simple}" \
        UV_HTTP_TIMEOUT="${UV_HTTP_TIMEOUT:-120}" \
        uv sync --frozen --no-dev --python "$_py"); then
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
      if (cd "$_stage/web" && pnpm config set registry "${NPM_REGISTRY:-https://registry.npmjs.org}" && CI=true pnpm install --frozen-lockfile && CI=true pnpm build); then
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
  normalize_dify_venv "$_stage"
  release_info "Dify 依赖预构建完成"
  return 0
}

build_dify_offline_deps_docker() {
  _stage="$1"
  command -v docker >/dev/null 2>&1 || {
    release_err "跨平台预构建需要 Docker"
    return 1
  }
  case "$DIFY_ARCH" in
    aarch64) _platform="linux/arm64" ;;
    x86_64) _platform="linux/amd64" ;;
  esac
  _proxy="${DIFY_BUILD_PROXY:-}"
  _auto_proxy=1
  case "$_proxy" in
    none|direct|0)
      _proxy=""
      _auto_proxy=0
      ;;
  esac
  if [ "$_auto_proxy" -eq 1 ] && [ -z "$_proxy" ] && command -v nc >/dev/null 2>&1 \
    && nc -z 127.0.0.1 7891 >/dev/null 2>&1; then
    _proxy="http://host.docker.internal:7891"
  fi
  _cache_root="$OUT_DIR/.build-cache/dify-${DIFY_ARCH}"
  mkdir -p "$_cache_root/uv" "$_cache_root/pnpm"
  _host_uv_dir="$OUT_DIR/tools/uv-${DIFY_ARCH}"
  [ -d "$_host_uv_dir" ] || _host_uv_dir="$OUT_DIR/tools/uv-${DIFY_ARCH}-unknown-linux-gnu"
  [ -d "$_host_uv_dir" ] || _host_uv_dir="$OUT_DIR/tools"
  release_info "在 Docker ${_platform} 中预构建 Dify 依赖..."
  docker run --rm --platform "$_platform" \
    -e HTTP_PROXY="$_proxy" -e HTTPS_PROXY="$_proxy" \
    -e http_proxy="$_proxy" -e https_proxy="$_proxy" \
    -e UV_INDEX_URL="${UV_INDEX_URL:-https://pypi.org/simple}" \
    -e UV_HTTP_TIMEOUT="${UV_HTTP_TIMEOUT:-180}" \
    -e UV_VERSION="${UV_VERSION:-0.6.14}" \
    -e NPM_REGISTRY="${NPM_REGISTRY:-https://registry.npmjs.org}" \
    -e NODE_OPTIONS="${NODE_OPTIONS:---max-old-space-size=4096}" \
    -v "$_stage:/work:rw" \
    -v "$_cache_root/uv:/root/.cache/uv:rw" \
    -v "$_cache_root/pnpm:/root/.local/share/pnpm/store:rw" \
    -v "$_host_uv_dir:/host-uv:ro" \
    -w /work \
    node:22-bookworm \
    bash -lc '
      set -euo pipefail
      for try in 1 2 3 4 5; do
        apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --fix-missing \
          python3 python3-venv python3-dev libpython3.11 build-essential curl ca-certificates git \
          pkg-config libffi-dev libssl-dev libpq-dev default-libmysqlclient-dev \
          libxml2-dev libxslt1-dev zlib1g-dev libjpeg-dev libmagic-dev \
          libgmp-dev libmpfr-dev libmpc-dev && break
        [ "$try" -lt 5 ] || exit 1
        apt-get -f install -y --fix-missing || true
        apt-get clean || true
        sleep 5
      done
      rm -rf /var/lib/apt/lists/*
      if [ -x /host-uv/uv ]; then
        cp /host-uv/uv /usr/local/bin/uv
        chmod +x /usr/local/bin/uv
      fi
      if ! uv --version >/dev/null 2>&1; then
        python3 -m venv /tmp/uv-bootstrap
        /tmp/uv-bootstrap/bin/pip install --no-cache-dir "uv==${UV_VERSION:-0.6.14}"
        cp /tmp/uv-bootstrap/bin/uv /usr/local/bin/uv
        chmod +x /usr/local/bin/uv
      fi
      if ! uv --version >/dev/null 2>&1; then
        curl -LsSf https://astral.sh/uv/install.sh | sh
        export PATH="/root/.local/bin:$PATH"
      fi
      uv --version
      corepack enable
      corepack prepare pnpm@10.27.0 --activate
      cd /work/api
      for try in 1 2 3 4 5; do
        UV_LINK_MODE=copy uv sync --frozen --no-dev --python /usr/bin/python3 && break
        [ "$try" -lt 5 ] || exit 1
        sleep 5
      done
      cd /work/web
      pnpm config set registry "$NPM_REGISTRY"
      for try in 1 2 3 4 5; do
        CI=true pnpm install --frozen-lockfile && CI=true pnpm build && break
        [ "$try" -lt 5 ] || exit 1
        sleep 5
      done
    ' || return 1
  normalize_dify_venv "$_stage" || return 1
  printf '%s\n' "deps=prebuilt" >"$_stage/.aicodeaudit-dify-deps-ready"
  printf '%s\n' "python=/usr/bin/python3.11" >>"$_stage/.aicodeaudit-dify-deps-ready"
  printf '%s\n' "builder=docker" >>"$_stage/.aicodeaudit-dify-deps-ready"
  printf '%s\n' "packed_at=$(release_build_time)" >>"$_stage/.aicodeaudit-dify-deps-ready"
}

build_dify_offline_deps() {
  _stage="$1"
  if [ "${BUILD_OFFLINE_DEPS:-0}" != "1" ]; then
    return 0
  fi
  _host_arch="$(uname -m 2>/dev/null || true)"
  case "$_host_arch" in
    amd64) _host_arch=x86_64 ;;
    arm64) _host_arch=aarch64 ;;
  esac
  if [ "$(uname -s 2>/dev/null || true)" = "Linux" ] && [ "$_host_arch" = "$DIFY_ARCH" ]; then
    build_dify_offline_deps_local "$_stage"
  else
    build_dify_offline_deps_docker "$_stage"
  fi
}

build_dify_offline_deps "$STAGE" || {
  if [ "${BUILD_OFFLINE_DEPS:-0}" = "1" ]; then
    exit 1
  fi
}

find "$STAGE" \( -name '.DS_Store' -o -name '._*' -o -name '__MACOSX' \) -exec rm -rf {} + 2>/dev/null || true

# 记录版本元数据，便于安装脚本识别
printf '%s\n' "$DIFY_VERSION" >"$STAGE/.aicodeaudit-dify-version"
printf '%s\n' "$DIFY_ARCH" >"$STAGE/.aicodeaudit-dify-arch"
record_dify_glibc_max "$STAGE"
cat >"$STAGE/OFFLINE-README.txt" <<EOF
AICodeaudit Dify 离线源码包
version=${DIFY_VERSION}
arch=${DIFY_ARCH}
glibc_max=$(cat "$STAGE/.aicodeaudit-dify-glibc-max" 2>/dev/null || printf unknown)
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
