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
PACKAGE_ARCH="$(release_target_arch)"
PACKAGE_RUNTIME_TAG="${TARGET_RUNTIME_TAG:-el9}"
OFFLINE_BUNDLE_SCOPE="${OFFLINE_BUNDLE_SCOPE:-all}"

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  RELEASE_VERSION="$VERSION" sh "$SCRIPT_DIR/build-release.sh"
fi

if [ ! -f "$BUILD_DIR/backend/code-audit-backend.jar" ]; then
  release_err "未找到构建产物: $BUILD_DIR/backend/code-audit-backend.jar"
  release_err "请先执行: sh scripts/build-release.sh"
  exit 1
fi

if [ "${SKIP_DIFY_OFFLINE:-0}" != "1" ] \
  && [ ! -f "$ROOT_DIR/third-party/dify-offline-$(release_dify_version "$ROOT_DIR")-${PACKAGE_ARCH}.tar.gz" ]; then
  TARGET_ARCH="$PACKAGE_ARCH" sh "$SCRIPT_DIR/pack-dify-offline.sh"
fi

# 完全离线：默认在有 Docker 的 Rocky 9 构建机上预下载全部依赖
BUILD_OFFLINE_FULL="${BUILD_OFFLINE_FULL:-1}"

if [ "${BUILD_OFFLINE_FULL}" = "1" ]; then
  # RUNTIME_TAG 必须与 TARGET_RUNTIME_TAG 一致，否则默认会打成 el9，CentOS7/glibc2.17 无法安装
  TARGET_ARCH="$PACKAGE_ARCH" RUNTIME_TAG="$PACKAGE_RUNTIME_TAG" FORCE_REPACK=1 \
    sh "$SCRIPT_DIR/pack-offline-runtime.sh"
  case "$PACKAGE_RUNTIME_TAG" in
    el7|centos7|rhel7|linux7)
      # CentOS 7：优先 Dify 官方镜像 rootfs（chroot，自带高版本 glibc），宿主仅需 glibc 2.17
      if [ ! -f "$ROOT_DIR/third-party/dify-offline-$(release_dify_version "$ROOT_DIR")-${PACKAGE_ARCH}.tar.gz" ]; then
        TARGET_ARCH="$PACKAGE_ARCH" sh "$SCRIPT_DIR/pack-dify-offline.sh" || true
      fi
      # EL7 系统 PG 过旧：把 PostgreSQL 15 rootfs 打进安装包（已存在且架构正确则跳过重拉）
      TARGET_ARCH="$PACKAGE_ARCH" sh "$SCRIPT_DIR/pack-postgresql-rootfs.sh" || {
        release_err "PostgreSQL 15 rootfs 打包失败（EL7 完全离线必需）"
        exit 1
      }
      ;;
    *)
      TARGET_ARCH="$PACKAGE_ARCH" FORCE_REPACK=1 BUILD_OFFLINE_DEPS=1 sh "$SCRIPT_DIR/pack-dify-offline.sh"
      ;;
  esac
  TARGET_ARCH="$PACKAGE_ARCH" FORCE_REPACK=1 sh "$SCRIPT_DIR/pack-dify-rootfs.sh"
elif [ "${SKIP_OFFLINE_RUNTIME:-0}" != "1" ] \
  && [ ! -f "$ROOT_DIR/third-party/.offline-install" ]; then
  TARGET_ARCH="$PACKAGE_ARCH" RUNTIME_TAG="$PACKAGE_RUNTIME_TAG" \
    sh "$SCRIPT_DIR/pack-offline-runtime.sh" || true
  case "$PACKAGE_RUNTIME_TAG" in
    el7|centos7|rhel7|linux7)
      TARGET_ARCH="$PACKAGE_ARCH" sh "$SCRIPT_DIR/pack-postgresql-rootfs.sh" || true
      ;;
  esac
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
if [ -f "$ROOT_DIR/scripts/verify-offline-bundle.sh" ]; then
  cp "$ROOT_DIR/scripts/verify-offline-bundle.sh" "$STAGING/scripts/"
  chmod +x "$STAGING/scripts/verify-offline-bundle.sh"
fi
if [ -f "$ROOT_DIR/scripts/audit-native-offline.sh" ]; then
  cp "$ROOT_DIR/scripts/audit-native-offline.sh" "$STAGING/scripts/"
  chmod +x "$STAGING/scripts/audit-native-offline.sh"
fi
if [ -f "$ROOT_DIR/scripts/verify-full-offline-assets.sh" ]; then
  cp "$ROOT_DIR/scripts/verify-full-offline-assets.sh" "$STAGING/scripts/"
  chmod +x "$STAGING/scripts/verify-full-offline-assets.sh"
fi
if [ -f "$ROOT_DIR/scripts/pack-plugin-python-wheels.sh" ]; then
  cp "$ROOT_DIR/scripts/pack-plugin-python-wheels.sh" "$STAGING/scripts/"
  chmod +x "$STAGING/scripts/pack-plugin-python-wheels.sh"
fi
touch "$STAGING/tools/.gitkeep"

# 离线依赖：
# target：只复制当前架构/运行时，适合单机小包。
# all：复制所有已下载的裸机依赖，安装器在目标机按架构和发行版选择。
if [ "$OFFLINE_BUNDLE_SCOPE" = "all" ]; then
  release_copy_all_offline_assets "$ROOT_DIR" "$STAGING"
else
  release_copy_dify_offline "$ROOT_DIR" "$STAGING"
  release_copy_codeql_offline "$ROOT_DIR" "$STAGING"
  release_copy_db_offline "$ROOT_DIR" "$STAGING"
  release_copy_offline_runtime "$ROOT_DIR" "$STAGING"
fi
release_write_dify_component_manifest "$ROOT_DIR" "$STAGING"

(
  cd "$STAGING"
  case "$PACKAGE_RUNTIME_TAG" in
    el7|centos7|rhel7|linux7) _verify_pkg=yum ;;
    *) _verify_pkg=dnf ;;
  esac
  TARGET_PKG="$_verify_pkg" TARGET_ARCH="$PACKAGE_ARCH" TARGET_RUNTIME_TAG="$PACKAGE_RUNTIME_TAG" \
    sh scripts/verify-offline-bundle.sh
  # 护栏审计依赖目标机 yum/dnf 行为；在 macOS 打包机上可能误报，不阻断出包
  sh scripts/audit-native-offline.sh || \
    printf '\033[1;33m[WARN]\033[0m audit-native-offline 未完全通过（打包机环境限制），已忽略并继续出包\n'
)

if [ "${SKIP_OFFLINE_TRANSACTION_TEST:-0}" != "1" ]; then
  OFFLINE_ROOT="$STAGING" TARGET_ARCH="$PACKAGE_ARCH" RUNTIME_TAG="$PACKAGE_RUNTIME_TAG" \
    OFFLINE_TEST_IMAGE="${OFFLINE_TEST_IMAGE:-}" \
    sh "$SCRIPT_DIR/verify-offline-rpm-transaction.sh"
fi

cat >"$STAGING/third-party/.offline-install" <<EOF
offline=1
packed_at=$(release_build_time)
target_arch=$([ "$OFFLINE_BUNDLE_SCOPE" = "all" ] && printf all || printf '%s' "$PACKAGE_ARCH")
target_runtime_tag=$([ "$OFFLINE_BUNDLE_SCOPE" = "all" ] && printf all || printf '%s' "$PACKAGE_RUNTIME_TAG")
offline_bundle_scope=${OFFLINE_BUNDLE_SCOPE}
rpm_transaction_verified=$([ "${SKIP_OFFLINE_TRANSACTION_TEST:-0}" = "1" ] && printf 0 || printf 1)
required_components=runtime,mysql,postgresql,redis,nginx,nodejs,jdk8,jdk21,neo4j,dify,plugin-daemon,sandbox,squid,weaviate,uv
EOF

if [ "$OFFLINE_BUNDLE_SCOPE" = "all" ]; then
  sh "$STAGING/scripts/verify-full-offline-assets.sh" "$STAGING"
fi

STAGED_DIFY="$(find "$STAGING/third-party" -maxdepth 1 -type f \
  -name "dify-offline-$(release_dify_version "$ROOT_DIR")*.tar.gz" \
  -print -quit 2>/dev/null || true)"
STAGED_DIFY_ROOTFS="$(find "$STAGING/third-party/dify-rootfs" -type f -name 'api.tar.gz' -print -quit 2>/dev/null || true)"
if [ ! -f "$STAGED_DIFY" ] && [ ! -f "$STAGED_DIFY_ROOTFS" ]; then
  release_err "发布包缺少 Dify 离线包: $STAGED_DIFY"
  exit 1
fi
if [ -f "$STAGED_DIFY" ] && tar -tzf "$STAGED_DIFY" 2>/dev/null | grep -Eq '(^|/)(\.DS_Store|\._[^/]*|__MACOSX)(/|$)'; then
  release_err "Dify 离线包包含 macOS 元数据，拒绝生成发布包: $STAGED_DIFY"
  exit 1
fi

# 一键启动
cp "$ROOT_DIR/one-click-start.sh" "$STAGING/"
cp "$ROOT_DIR/one-click-start.sh" "$STAGING/一键启动.sh"
chmod +x "$STAGING/one-click-start.sh" "$STAGING/一键启动.sh" 2>/dev/null || true

# 避免把 macOS 桌面元数据打进 Linux 发布包
find "$STAGING" -depth \( -name '.DS_Store' -o -name '._*' -o -name '__MACOSX' \) -exec rm -rf {} + 2>/dev/null || true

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
dify_offline=third-party/dify-offline-*.tar.gz
codeql=third-party/codeql-linux64.zip
mysql_offline=third-party/mysql-*/runtime-rpms/ or *.rpm-bundle.tar
runtime_tag=$([ "$OFFLINE_BUNDLE_SCOPE" = "all" ] && printf all || printf '%s' "$PACKAGE_RUNTIME_TAG")
offline_bundle_scope=${OFFLINE_BUNDLE_SCOPE}
neo4j_offline=third-party/neo4j/neo4j-community-*-unix.tar.gz
dify_components=DIFY-COMPONENTS.manifest
sandbox=third-party/dify-sandbox/<arch>/dify-sandbox
plugin_daemon=third-party/plugin-daemon/<arch>/dify-plugin-daemon
ssrf_proxy=third-party/squid/<arch>/*.rpm
weaviate=third-party/weaviate/<arch>/weaviate
note=非 Docker 完整安装包；BUILD_OFFLINE_FULL=1 时目标机无需外网（含 Dify 预构建依赖）
EOF

sed "s/@VERSION@/${VERSION}/g" "$SCRIPT_DIR/templates/INSTALL-native.md" >"$STAGING/INSTALL.md"

# 追加离线说明
cat >>"$STAGING/INSTALL.md" <<EOF

## 本包已含离线依赖

- \`third-party/dify-offline-${DIFY_VER}-${PACKAGE_ARCH}.tar.gz\` — Dify 当前架构预构建包（安装时无需 GitHub/PyPI/npm）
- \`third-party/codeql-linux64.zip\` — CodeQL CLI（Linux 服务器）
- \`third-party/mysql-*/\` — MySQL 离线 RPM（按目标发行版命名）
- \`third-party/neo4j/neo4j-community-*-unix.tar.gz\` — Neo4j Community（unix 发行包）
- \`third-party/dify-sandbox/<arch>/\` — Dify Sandbox 0.2.12
- \`third-party/plugin-daemon/<arch>/\` — Dify plugin-daemon 0.5.2-local
- \`third-party/squid/<arch>/\` — Squid SSRF Proxy 离线 RPM
- \`third-party/weaviate/<arch>/\` — Weaviate 1.27.0

目标机**无需外网**即可由 \`install.sh\` 离线安装（需 \`third-party/.offline-install\` 与预构建 Dify 包）。

本包模式：\`${OFFLINE_BUNDLE_SCOPE}\`。当模式为 \`all\` 时，包内保留所有已下载的架构和发行版离线资源，安装器会按目标机架构及系统选择匹配内容。

完全离线打包（在有网络的构建机执行一次）：

\`\`\`bash
BUILD_OFFLINE_FULL=1 sh scripts/pack-aicodeaudit-bundle.sh
\`\`\`

含：runtime RPM、uv、Weaviate、Python wheels、插件依赖 wheels（python-wheels-plugins-*）、Dify 预构建 .venv/node_modules。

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
COPYFILE_DISABLE=1 tar -czf "$ARCHIVE" -C "$DIST_DIR" "$PKG_NAME"
if tar -tzf "$ARCHIVE" 2>/dev/null | grep -Eq '(^|/)(\.DS_Store|\._[^/]*|__MACOSX)(/|$)'; then
  release_err "发布包仍包含 macOS 元数据，拒绝发布: $ARCHIVE"
  rm -f "$ARCHIVE"
  exit 1
fi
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
