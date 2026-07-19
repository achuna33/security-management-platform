#!/bin/sh
# 打包非 Docker 安装版 -> Releases/dist/aicodeaudit-native-<version>.tar.gz
# 安装脚本唯一源码：install/native/（见 install/STRUCTURE.md）
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

ROOT_DIR="$(release_root_dir)"
cd "$ROOT_DIR"

VERSION="$(resolve_release_version)"
DIST_DIR="$ROOT_DIR/Releases/dist"
PKG_NAME="aicodeaudit-native-${VERSION}"
STAGING="$DIST_DIR/$PKG_NAME"
BUILD_DIR="$ROOT_DIR/Releases/$VERSION"

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  RELEASE_VERSION="$VERSION" sh "$SCRIPT_DIR/build-release.sh"
fi

if [ ! -f "$BUILD_DIR/backend/code-audit-backend.jar" ]; then
  release_err "未找到构建产物: $BUILD_DIR/backend/code-audit-backend.jar"
  release_err "请先执行: sh scripts/build-release.sh"
  exit 1
fi

release_info "打包非 Docker 安装版: ${PKG_NAME}.tar.gz"

rm -rf "$STAGING"
mkdir -p "$STAGING/config" "$STAGING/install/native"

cp -R "$BUILD_DIR/backend" "$STAGING/"
cp -R "$BUILD_DIR/frontend" "$STAGING/"
cp "$BUILD_DIR/MANIFEST.txt" "$STAGING/"

cp "$ROOT_DIR/config/application.properties.example" \
  "$STAGING/config/application.properties.example"
cp "$ROOT_DIR/.env.example" "$STAGING/config/env.example"

for f in \
  install.sh retry-install.sh install-runtime.sh install-dify-baremetal.sh install-deps-baremetal.sh \
  start-native.sh stop-native.sh restart.sh status-native.sh start-dify.sh uninstall.sh \
  prompt-common.sh os-detect.sh check-prereqs.sh paths.sh setup-local.sh; do
  cp "$ROOT_DIR/install/native/$f" "$STAGING/install/native/"
done
cp -R "$ROOT_DIR/install/native/lib" "$STAGING/install/native/"
cp -R "$ROOT_DIR/install/native/neo4j" "$STAGING/install/native/"
cp -R "$ROOT_DIR/install/native/templates" "$STAGING/install/native/"
cp -R "$ROOT_DIR/install/native/sql" "$STAGING/install/native/" 2>/dev/null || true
cp -R "$ROOT_DIR/install/native/config" "$STAGING/install/native/" 2>/dev/null || true
cp "$ROOT_DIR/install/STRUCTURE.md" "$STAGING/install/" 2>/dev/null || true
cp "$ROOT_DIR/install/README.md" "$STAGING/install/" 2>/dev/null || true
mkdir -p "$STAGING/docs"
cp "$ROOT_DIR/docs/install-native-bare-metal.md" "$STAGING/docs/" 2>/dev/null || true
chmod +x "$STAGING/install/native/"*.sh 2>/dev/null || true
chmod +x "$STAGING/install/native/lib/"*.sh 2>/dev/null || true
chmod +x "$STAGING/install/native/neo4j/"*.sh 2>/dev/null || true

sed "s/@VERSION@/${VERSION}/g" "$SCRIPT_DIR/templates/INSTALL-native.md" >"$STAGING/INSTALL.md"

# Dify / MySQL / Neo4j 离线包 + 一键启动
release_copy_dify_offline "$ROOT_DIR" "$STAGING"
release_copy_db_offline "$ROOT_DIR" "$STAGING"
cp "$ROOT_DIR/one-click-start.sh" "$STAGING/"
cp "$ROOT_DIR/one-click-start.sh" "$STAGING/一键启动.sh"
chmod +x "$STAGING/one-click-start.sh" "$STAGING/一键启动.sh" 2>/dev/null || true
# Native 根入口：转发到 install/native
cat >"$STAGING/install.sh" <<'EOF'
#!/bin/sh
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
exec sh "$ROOT/install/native/install.sh" "$@"
EOF
cat >"$STAGING/start.sh" <<'EOF'
#!/bin/sh
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
exec sh "$ROOT/install/native/start-native.sh" "$@"
EOF
chmod +x "$STAGING/install.sh" "$STAGING/start.sh"

mkdir -p "$DIST_DIR"
ARCHIVE="$DIST_DIR/${PKG_NAME}.tar.gz"
rm -f "$ARCHIVE" "${ARCHIVE}.sha256"

tar -czf "$ARCHIVE" -C "$DIST_DIR" "$PKG_NAME"
write_sha256_file "$ARCHIVE"

# 单独 JAR 便于只升级后端
JAR_OUT="$DIST_DIR/aicodeaudit-backend-${VERSION}.jar"
cp "$STAGING/backend/code-audit-backend.jar" "$JAR_OUT"
write_sha256_file "$JAR_OUT"

release_info "完成: $ARCHIVE"
release_info "      ${ARCHIVE}.sha256"
release_info "      $JAR_OUT"
