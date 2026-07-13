#!/bin/sh
# 打包完整非 Docker 安装包 -> Releases/dist/AICodeaudit.tar.gz
# 含：JAR/前端、Native 安装脚本、Dify 离线包、CodeQL（Linux）、一键启动
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

ROOT_DIR="$(release_root_dir)"
cd "$ROOT_DIR"

VERSION="$(resolve_release_version)"
DIST_DIR="$ROOT_DIR/Releases/dist"
PKG_NAME="AICodeaudit"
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

if [ "${SKIP_DIFY_OFFLINE:-0}" != "1" ] \
  && [ ! -f "$ROOT_DIR/third-party/dify-offline-$(release_dify_version "$ROOT_DIR").tar.gz" ]; then
  sh "$SCRIPT_DIR/pack-dify-offline.sh" || true
fi

release_info "打包完整安装包（非 Docker）: ${PKG_NAME}.tar.gz"

rm -rf "$STAGING"
mkdir -p "$STAGING/config" "$STAGING/install/native" "$STAGING/scripts" "$STAGING/docs" "$STAGING/tools"

cp -R "$BUILD_DIR/backend" "$STAGING/"
cp -R "$BUILD_DIR/frontend" "$STAGING/"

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
cp "$ROOT_DIR/docs/install-native-bare-metal.md" "$STAGING/docs/" 2>/dev/null || true
chmod +x "$STAGING/install/native/"*.sh 2>/dev/null || true
chmod +x "$STAGING/install/native/lib/"*.sh 2>/dev/null || true
chmod +x "$STAGING/install/native/neo4j/"*.sh 2>/dev/null || true

# CodeQL 安装脚本
if [ -f "$ROOT_DIR/scripts/install-codeql.sh" ]; then
  cp "$ROOT_DIR/scripts/install-codeql.sh" "$STAGING/scripts/"
  chmod +x "$STAGING/scripts/install-codeql.sh"
fi
touch "$STAGING/tools/.gitkeep"

# 离线依赖：Dify + CodeQL
release_copy_dify_offline "$ROOT_DIR" "$STAGING"
release_copy_codeql_offline "$ROOT_DIR" "$STAGING"

# 一键启动
cp "$ROOT_DIR/one-click-start.sh" "$STAGING/"
cp "$ROOT_DIR/one-click-start.sh" "$STAGING/一键启动.sh"
chmod +x "$STAGING/one-click-start.sh" "$STAGING/一键启动.sh" 2>/dev/null || true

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

DIFY_VER="$(release_dify_version "$ROOT_DIR")"
GIT_SHA="$(release_git_sha "$ROOT_DIR")"
BUILD_TIME="$(release_build_time)"

cat >"$STAGING/MANIFEST.txt" <<EOF
product=AICodeaudit
edition=native-full
version=${VERSION}
built_at=${BUILD_TIME}
git_commit=${GIT_SHA}
one_click=./一键启动.sh
install=./install.sh
dify_offline=third-party/dify-offline-${DIFY_VER}.tar.gz
codeql=third-party/codeql-linux64.zip
note=非 Docker 完整安装包；MySQL/Neo4j/JDK 由安装向导从系统仓库安装
EOF

sed "s/@VERSION@/${VERSION}/g" "$SCRIPT_DIR/templates/INSTALL-native.md" >"$STAGING/INSTALL.md"

# 追加离线说明
cat >>"$STAGING/INSTALL.md" <<EOF

## 本包已含离线依赖

- \`third-party/dify-offline-${DIFY_VER}.tar.gz\` — Dify 源码（安装时无需 GitHub）
- \`third-party/codeql-linux64.zip\` — CodeQL CLI（Linux 服务器）

安装完成后可执行：

\`\`\`bash
sh scripts/install-codeql.sh
\`\`\`

将 CodeQL 解压到 \`tools/codeql/\`。
EOF

mkdir -p "$DIST_DIR"
ARCHIVE="$DIST_DIR/${PKG_NAME}.tar.gz"
rm -f "$ARCHIVE" "${ARCHIVE}.sha256"

release_info "压缩中（含 CodeQL，可能较慢）..."
tar -czf "$ARCHIVE" -C "$DIST_DIR" "$PKG_NAME"
write_sha256_file "$ARCHIVE"

# 同步一份到仓库上级 dist/（若存在）便于取用
PARENT_DIST="$(cd "$ROOT_DIR/.." && pwd)/dist"
if [ -d "$PARENT_DIST" ] || mkdir -p "$PARENT_DIST" 2>/dev/null; then
  cp "$ARCHIVE" "$PARENT_DIST/AICodeaudit.tar.gz"
  cp "${ARCHIVE}.sha256" "$PARENT_DIST/AICodeaudit.tar.gz.sha256" 2>/dev/null || true
  release_info "已复制: $PARENT_DIST/AICodeaudit.tar.gz"
fi

release_info "完成: $ARCHIVE"
ls -lh "$ARCHIVE" "${ARCHIVE}.sha256"
