#!/bin/sh
# 打包 Docker 安装版 -> Releases/dist/aicodeaudit-docker-<version>.tar.gz
# 安装脚本唯一源码：install/docker/（见 install/STRUCTURE.md）
#
# 镜像版：包内只含安装脚本、compose 文件与文档。全部服务镜像由 scripts/pack-images-release.sh
# 另行导出为 aicodeaudit-backend-images-<version>-<os>-<arch>.tar.gz，安装时经
#   ./install.sh --images <镜像包> 导入。包内不携带 Dockerfile 与构建上下文，compose 文件
# 原样拷贝（单一来源），由 docker-compose.release*.yml 叠加层把 build: 换成预构建镜像。
#
# 可选环境变量：
#   SKIP_BUILD=1   不触发 build-release.sh（CI 中 native 包已构建）
#   MINIO_IMAGE=   固定版本的 minio 镜像（CI 由 scripts/resolve-minio-image.sh 解析），
#                  写入 MANIFEST.txt 供安装脚本注入 compose；缺省 minio/minio:latest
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
MINIO_IMAGE="${MINIO_IMAGE:-minio/minio:latest}"
IMAGE_PLATFORM="$(release_image_platform)"
IMAGES_TARBALL="aicodeaudit-backend-images-${VERSION}-${IMAGE_PLATFORM}.tar.gz"

# 确保与 native 包同一次构建（版本守卫在 build-release.sh 内）；包本身不含构建产物
if [ "${SKIP_BUILD:-0}" != "1" ]; then
  RELEASE_VERSION="$VERSION" sh "$SCRIPT_DIR/build-release.sh"
elif [ ! -d "$BUILD_DIR" ]; then
  release_err "未找到构建目录 $BUILD_DIR"
  release_err "请先执行 sh scripts/build-release.sh 或去掉 SKIP_BUILD=1"
  exit 1
fi

release_info "打包 Docker 安装版（镜像版：脚本 + compose，不含源码与镜像）: ${PKG_NAME}.tar.gz"

rm -rf "$STAGING"
mkdir -p \
  "$STAGING/install/docker" \
  "$STAGING/docker/mysql" \
  "$STAGING/scripts" \
  "$STAGING/docs" \
  "$STAGING/config" \
  "$STAGING/third-party" \
  "$STAGING/tools"

copy_required() {
  # copy_required <相对 ROOT_DIR 的源路径>：必需文件缺失即失败
  if [ ! -f "$ROOT_DIR/$1" ]; then
    release_err "缺少必需文件: $1"
    exit 1
  fi
  cp "$ROOT_DIR/$1" "$STAGING/$1"
}

# 根脚本与 .env 模板
for f in .env.example \
  install.sh start.sh stop.sh status.sh install.bat start.bat stop.bat status.bat; do
  if [ -f "$ROOT_DIR/$f" ]; then
    cp "$ROOT_DIR/$f" "$STAGING/"
    chmod +x "$STAGING/$f" 2>/dev/null || true
  fi
done

# 镜像版固定 compose 项目名：发布包目录名带版本号，若用 compose 默认的目录名作项目名，
# 每个版本都会得到一套全新的数据卷，升级后等同于空库。固定后跨版本升级
# （./install.sh --upgrade-from <旧目录>）沿用同一项目与数据卷。源码仓库的 .env.example 不受影响。
if ! grep -qE '^[[:space:]]*COMPOSE_PROJECT_NAME=' "$STAGING/.env.example"; then
  printf '\n# ── compose 项目名（镜像版固定，勿改）─────────────────────────────\n# 发布包目录名带版本号；若沿用 compose 默认的目录名作项目名，每个版本都会生成一套新的数据卷，\n# 升级后等同于空库。固定项目名后，跨版本升级沿用同一套数据卷。\nCOMPOSE_PROJECT_NAME=aicodeaudit-release\n' >>"$STAGING/.env.example"
fi

# Compose：base / overlay / release 叠加层原样拷贝（全部剖面的文件都带上，
# 避免旧发布包缺 overlay 导致 --profile full-stack、COMPOSE_OVERLAYS 报错）
for f in \
  docker-compose.yml docker-compose.standalone.yml \
  docker-compose.vuln-ops.yml docker-compose.redis.yml \
  docker-compose.java-deep.yml docker-compose.php-deep.yml docker-compose.node-deep.yml \
  docker-compose.csharp-deep.yml docker-compose.python-deep.yml docker-compose.cpp-deep.yml \
  docker-compose.release.yml docker-compose.release.vuln-ops.yml \
  docker-compose.release.php-deep.yml docker-compose.release.node-deep.yml \
  docker-compose.release.csharp-deep.yml docker-compose.release.python-deep.yml \
  docker-compose.release.cpp-deep.yml; do
  copy_required "$f"
done

# 安装脚本
copy_required install/README.md
[ -f "$ROOT_DIR/install/STRUCTURE.md" ] && cp "$ROOT_DIR/install/STRUCTURE.md" "$STAGING/install/"
[ -f "$ROOT_DIR/install/ISSUES.md" ] && cp "$ROOT_DIR/install/ISSUES.md" "$STAGING/install/"
[ -f "$ROOT_DIR/install/docker/README.md" ] && cp "$ROOT_DIR/install/docker/README.md" "$STAGING/install/docker/"
[ -f "$ROOT_DIR/install/docker/ISSUES.md" ] && cp "$ROOT_DIR/install/docker/ISSUES.md" "$STAGING/install/docker/"
cp "$ROOT_DIR/install/docker/"*.sh "$STAGING/install/docker/"
cp "$ROOT_DIR/install/docker/"*.bat "$STAGING/install/docker/" 2>/dev/null || true
chmod +x "$STAGING/install/docker/"*.sh 2>/dev/null || true

# 文档与辅助脚本
copy_required docs/docker.md
copy_required docs/installation.md
copy_required scripts/install-codeql.sh
chmod +x "$STAGING/scripts/install-codeql.sh"

# standalone / full-stack 的 MySQL 初始化脚本（compose 以 bind 方式挂载）
cp "$ROOT_DIR"/docker/mysql/*.sql "$STAGING/docker/mysql/" 2>/dev/null || true

# compose 卷挂载目录占位（backend 挂载 ./config ./third-party ./tools）
touch "$STAGING/config/.gitkeep" "$STAGING/third-party/.gitkeep" "$STAGING/tools/.gitkeep"

# 一键启动（未安装则先 install）
cp "$ROOT_DIR/one-click-start.sh" "$STAGING/"
cp "$ROOT_DIR/one-click-start.sh" "$STAGING/一键启动.sh"
chmod +x "$STAGING/one-click-start.sh" "$STAGING/一键启动.sh" 2>/dev/null || true

GIT_SHA="$(release_git_sha "$ROOT_DIR")"
BUILD_TIME="$(release_build_time)"

cat >"$STAGING/MANIFEST.txt" <<EOF
product=AICodeaudit
edition=docker-release
version=${VERSION}
built_at=${BUILD_TIME}
git_commit=${GIT_SHA}
compose_min_version=2.24.0
install=./install.sh --images ${IMAGES_TARBALL}
one_click=./一键启动.sh
images_tarball=${IMAGES_TARBALL}
images=aicodeaudit/backend, aicodeaudit/frontend, aicodeaudit/frontend-integrated, aicodeaudit/security-agent-verifier, aicodeaudit/vuln-ops-backend, aicodeaudit/vuln-ops-frontend, mysql:8.0, neo4j:5.26-community, ${MINIO_IMAGE}, redis:7-alpine
minio_image=${MINIO_IMAGE}
EOF

sed "s/@VERSION@/${VERSION}/g" "$SCRIPT_DIR/templates/INSTALL-docker.md" >"$STAGING/INSTALL.md"

release_forbid_sensitive_files "$STAGING"

mkdir -p "$DIST_DIR"
ARCHIVE="$DIST_DIR/${PKG_NAME}.tar.gz"
rm -f "$ARCHIVE" "${ARCHIVE}.sha256"

tar -czf "$ARCHIVE" -C "$DIST_DIR" "$PKG_NAME"
write_sha256_file "$ARCHIVE"

release_info "完成: $ARCHIVE"
release_info "      ${ARCHIVE}.sha256"
release_info "      镜像包（另由 pack-images-release.sh 产出）: ${IMAGES_TARBALL}"
