#!/bin/sh
# 打包 Docker 安装版 -> Releases/dist/aicodeaudit-docker-<version>.tar.gz
# 安装脚本唯一源码：install/docker/（见 install/STRUCTURE.md）
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

ROOT_DIR="$(release_root_dir)"
cd "$ROOT_DIR"

VERSION="$(resolve_release_version)"
DIST_DIR="$ROOT_DIR/Releases/dist"
PKG_NAME="aicodeaudit-docker-${VERSION}"
STAGING="$DIST_DIR/$PKG_NAME"
BUILD_DIR="$ROOT_DIR/Releases/$VERSION"

# 确保已有构建产物
if [ "${SKIP_BUILD:-0}" != "1" ]; then
  RELEASE_VERSION="$VERSION" sh "$SCRIPT_DIR/build-release.sh"
elif [ ! -f "$BUILD_DIR/backend/code-audit-backend.jar" ]; then
  release_err "未找到 $BUILD_DIR/backend/code-audit-backend.jar"
  release_err "请先执行 sh scripts/build-release.sh 或去掉 SKIP_BUILD=1"
  exit 1
fi

if [ ! -d "$BUILD_DIR/frontend" ] || [ ! -f "$BUILD_DIR/frontend/index.html" ]; then
  release_err "未找到前端构建产物: $BUILD_DIR/frontend/"
  exit 1
fi

release_info "打包 Docker 安装版（仅制品，无源码）: ${PKG_NAME}.tar.gz"

rm -rf "$STAGING"
mkdir -p \
  "$STAGING/install/docker" \
  "$STAGING/install" \
  "$STAGING/docker/backend" \
  "$STAGING/docker/nginx" \
  "$STAGING/artifacts/backend" \
  "$STAGING/artifacts/frontend" \
  "$STAGING/scripts" \
  "$STAGING/docs" \
  "$STAGING/third-party" \
  "$STAGING/tools"

# Compose 与根脚本
for f in docker-compose.yml docker-compose.standalone.yml .env.example \
  install.sh start.sh stop.sh status.sh install.bat start.bat stop.bat status.bat; do
  if [ -f "$ROOT_DIR/$f" ]; then
    cp "$ROOT_DIR/$f" "$STAGING/"
    chmod +x "$STAGING/$f" 2>/dev/null || true
  fi
done

# 将 compose 指向 release Dockerfile（预构建制品）
for compose in docker-compose.yml docker-compose.standalone.yml; do
  if [ -f "$STAGING/$compose" ]; then
    sed \
      -e 's|dockerfile: backend/Dockerfile|dockerfile: docker/backend.Dockerfile.release|' \
      -e 's|dockerfile: frontend/Dockerfile|dockerfile: docker/frontend.Dockerfile.release|' \
      -e 's|dockerfile: docker/backend.Dockerfile.standalone|dockerfile: docker/backend.Dockerfile.release|' \
      -e 's|dockerfile: docker/frontend.Dockerfile.standalone|dockerfile: docker/frontend.Dockerfile.release|' \
      "$ROOT_DIR/$compose" >"$STAGING/$compose"
  fi
done

cp "$ROOT_DIR/install/README.md" "$STAGING/install/"
cp "$ROOT_DIR/install/STRUCTURE.md" "$STAGING/install/" 2>/dev/null || true
cp "$ROOT_DIR/install/ISSUES.md" "$STAGING/install/" 2>/dev/null || true
cp "$ROOT_DIR/install/docker/ISSUES.md" "$STAGING/install/docker/" 2>/dev/null || true
cp "$ROOT_DIR/install/docker/"*.sh "$STAGING/install/docker/" 2>/dev/null || true
cp "$ROOT_DIR/install/docker/"*.bat "$STAGING/install/docker/" 2>/dev/null || true

cp "$ROOT_DIR/docs/docker.md" "$STAGING/docs/"
cp "$ROOT_DIR/docs/installation.md" "$STAGING/docs/" 2>/dev/null || true

cp "$ROOT_DIR/docker/backend.Dockerfile.release" "$STAGING/docker/"
cp "$ROOT_DIR/docker/frontend.Dockerfile.release" "$STAGING/docker/"
cp "$ROOT_DIR/docker/backend/entrypoint.sh" "$STAGING/docker/backend/"
cp "$ROOT_DIR/docker/nginx/default.conf" "$STAGING/docker/nginx/"

cp "$BUILD_DIR/backend/code-audit-backend.jar" "$STAGING/artifacts/backend/"
# shellcheck disable=SC2086
cp -R "$BUILD_DIR/frontend/"* "$STAGING/artifacts/frontend/"

cp "$ROOT_DIR/scripts/install-codeql.sh" "$STAGING/scripts/"
chmod +x "$STAGING/scripts/install-codeql.sh"

# Compose 卷挂载目录占位 + Dify 离线包
touch "$STAGING/tools/.gitkeep"
release_copy_dify_offline "$ROOT_DIR" "$STAGING"

# 一键启动（未安装则先 install）
cp "$ROOT_DIR/one-click-start.sh" "$STAGING/"
cp "$ROOT_DIR/one-click-start.sh" "$STAGING/一键启动.sh"
chmod +x "$STAGING/one-click-start.sh" "$STAGING/一键启动.sh" 2>/dev/null || true

GIT_SHA="$(release_git_sha "$ROOT_DIR")"
BUILD_TIME="$(release_build_time)"
DIFY_VER="$(release_dify_version "$ROOT_DIR")"

cat >"$STAGING/MANIFEST.txt" <<EOF
product=AICodeaudit
edition=docker
version=${VERSION}
built_at=${BUILD_TIME}
git_commit=${GIT_SHA}
install=./install.sh
one_click=./一键启动.sh
artifacts=artifacts/backend/code-audit-backend.jar, artifacts/frontend/
dockerfiles=docker/backend.Dockerfile.release, docker/frontend.Dockerfile.release
dify_version=${DIFY_VER}
dify_offline=third-party/dify-offline-${DIFY_VER}.tar.gz (if present)
EOF

sed "s/@VERSION@/${VERSION}/g" "$SCRIPT_DIR/templates/INSTALL-docker.md" >"$STAGING/INSTALL.md"

mkdir -p "$DIST_DIR"
ARCHIVE="$DIST_DIR/${PKG_NAME}.tar.gz"
rm -f "$ARCHIVE" "${ARCHIVE}.sha256"

tar -czf "$ARCHIVE" -C "$DIST_DIR" "$PKG_NAME"
write_sha256_file "$ARCHIVE"

release_info "完成: $ARCHIVE"
release_info "      ${ARCHIVE}.sha256"
