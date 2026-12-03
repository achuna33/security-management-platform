#!/bin/sh
# 打包「引擎程序」的两个发布包。前置：scripts/pack-engine-dist.sh 已产出 engine-dist/
# （发布流程中由 release.yml 的 build-engines job 以 STRICT=1 调用）。
#
#   aicodeaudit-engines-docker-<version>.tar.gz   Docker 引擎安装包：install.sh（转发）+ install-engines.sh
#                                                 + INSTALL.md + MANIFEST.txt
#   aicodeaudit-engines-dist-<version>.tar.gz     engine-dist 分发包：<ENGINE>-<version>.tar.gz × 8 + index.json
#
# 引擎镜像包 aicodeaudit-engines-images-<version>-<os>-<arch>.tar.gz 由 pack-images-release.sh 另行导出。
#
# 环境变量：
#   ENGINE_DIST_VERSION  engine-dist 包的版本（缺省取发布版本；须与调用 pack-engine-dist.sh 时一致）
#   DIST_SRC             engine-dist 来源目录（缺省 AICodeaudit/engine-dist）
#   SKIP_DIST_CHECK=1    跳过「八个引擎包齐全且版本一致」校验（仅本地调试）
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

ROOT_DIR="$(release_root_dir)"
cd "$ROOT_DIR"

VERSION="$(resolve_release_version)"
DIST_VERSION="${ENGINE_DIST_VERSION:-$VERSION}"
DIST_SRC="${DIST_SRC:-$ROOT_DIR/engine-dist}"
DIST_DIR="$ROOT_DIR/Releases/dist"
IMAGE_PLATFORM="$(release_image_platform)"
IMAGES_TARBALL="aicodeaudit-engines-images-${VERSION}-${IMAGE_PLATFORM}.tar.gz"
ALL_ENGINES="JAVA_DEEP GO_DEEP PHP_SAST NODE_SAST CSHARP_SAST PYTHON_SAST CPP_SAST AI_MEM"

# 八个引擎包必须齐全、版本一致且文件存在（逐引擎比对 index.json，而不是只看文件名）
if [ "${SKIP_DIST_CHECK:-0}" != "1" ]; then
  [ -f "$DIST_SRC/index.json" ] || {
    release_err "未找到 $DIST_SRC/index.json：请先执行 sh scripts/pack-engine-dist.sh"
    exit 1
  }
  # shellcheck disable=SC2086
  missing="$(python3 - "$DIST_SRC/index.json" "$DIST_VERSION" $ALL_ENGINES <<'PY'
import json, os, sys
index, ver, *engines = sys.argv[1:]
try:
    pkgs = {p.get("engineCode"): p for p in json.load(open(index)).get("packages", [])}
except Exception:
    pkgs = {}
missing = []
for e in engines:
    p = pkgs.get(e) or {}
    pkg_file = os.path.join(os.path.dirname(index), "%s-%s.tar.gz" % (e, ver))
    if p.get("version") != ver or not os.path.isfile(pkg_file):
        missing.append(e)
print(" ".join(missing))
PY
)"
  if [ -n "$missing" ]; then
    release_err "engine-dist 缺少以下引擎的 ${DIST_VERSION} 版本包: $missing"
    release_err "请重新打包: STRICT=1 ENGINE_DIST_VERSION=$DIST_VERSION sh scripts/pack-engine-dist.sh"
    exit 1
  fi
fi

# engine-dist 的目标平台取自 index.json（pack-engine-dist.sh 写入；缺省 linux-amd64）
DIST_PLATFORM="$(python3 -c 'import json,sys
try:
    pkgs = json.load(open(sys.argv[1])).get("packages", [])
    print((pkgs[0].get("platform") if pkgs else "") or "linux-amd64")
except Exception:
    print("linux-amd64")' "$DIST_SRC/index.json" 2>/dev/null || echo linux-amd64)"

GIT_SHA="$(release_git_sha "$ROOT_DIR")"
BUILD_TIME="$(release_build_time)"

write_manifest() {
  cat >"$1" <<EOF
product=AICodeaudit
edition=$2
version=${VERSION}
built_at=${BUILD_TIME}
git_commit=${GIT_SHA}
backend_version=${VERSION}
engines=JAVA_DEEP, GO_DEEP, PHP_SAST, NODE_SAST, CSHARP_SAST, PYTHON_SAST, CPP_SAST, AI_MEM
EOF
}

# ── 1) Docker 引擎安装包 ────────────────────────────────────────
PKG_NAME="aicodeaudit-engines-docker-${VERSION}"
STAGING="$DIST_DIR/$PKG_NAME"
rm -rf "$STAGING"
mkdir -p "$STAGING"
release_info "打包 Docker 引擎安装包: ${PKG_NAME}.tar.gz"

cp "$ROOT_DIR/install/docker/install-engines.sh" "$STAGING/install-engines.sh"
chmod +x "$STAGING/install-engines.sh"
cat >"$STAGING/install.sh" <<'EOF'
#!/bin/sh
# 根入口：转发到同目录的 install-engines.sh（安装逻辑唯一源码：AICodeaudit/install/docker/install-engines.sh）
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
exec sh "$ROOT/install-engines.sh" "$@"
EOF
chmod +x "$STAGING/install.sh"

sed -e "s/@VERSION@/${VERSION}/g" -e "s/@PLATFORM@/${IMAGE_PLATFORM}/g" \
  "$SCRIPT_DIR/templates/INSTALL-engines.md" >"$STAGING/INSTALL.md"

write_manifest "$STAGING/MANIFEST.txt" engines-docker-release
cat >>"$STAGING/MANIFEST.txt" <<EOF
install=./install.sh --images ${IMAGES_TARBALL}
images_tarball=${IMAGES_TARBALL}
EOF

release_forbid_sensitive_files "$STAGING"
ARCHIVE="$DIST_DIR/${PKG_NAME}.tar.gz"
rm -f "$ARCHIVE" "${ARCHIVE}.sha256"
tar -czf "$ARCHIVE" -C "$DIST_DIR" "$PKG_NAME"
write_sha256_file "$ARCHIVE"
release_info "完成: $ARCHIVE"
release_info "      ${ARCHIVE}.sha256"

# ── 2) engine-dist 分发包（产品内「引擎安装命令」使用） ────────────
PKG_NAME="aicodeaudit-engines-dist-${VERSION}"
STAGING="$DIST_DIR/$PKG_NAME"
rm -rf "$STAGING"
mkdir -p "$STAGING/engine-dist"
release_info "打包 engine-dist 分发包: ${PKG_NAME}.tar.gz"

for engine in $ALL_ENGINES; do
  cp "$DIST_SRC/$engine-$DIST_VERSION.tar.gz" "$STAGING/engine-dist/"
done
cp "$DIST_SRC/index.json" "$STAGING/engine-dist/index.json"

cat >"$STAGING/INSTALL.md" <<EOF
# AICodeaudit engine-dist 分发包 ${VERSION}

供产品内「引擎安装命令」使用（在已有运行时的容器内新增引擎实例），不用于 compose 安装。
配套后端版本：${VERSION}（\`index.json\` 的 \`backendVersion\`）。

## 使用

把 \`engine-dist/\` 的内容放入后端的 \`engine.install.dist-dir\`：

\`\`\`bash
# Docker 部署（dist-dir 默认 /app/engine-dist）
docker cp engine-dist/. <backend 容器>:/app/engine-dist/
\`\`\`

非 Docker 部署：把 \`engine-dist/\` 拷到后端工作目录下的 \`engine-dist/\`（或 \`engine.install.dist-dir\` 指向的目录）。

然后在页面「运维监控 → 扫描引擎」生成对应引擎的安装命令，在挂载了 \`uploads_data\` 卷的目标容器内执行。

## 包含

\`<ENGINE>-${DIST_VERSION}.tar.gz\` × 8 与 \`index.json\`（引擎 → 版本 / 文件 / sha256 / 尺寸）。目标平台：${DIST_PLATFORM}。
各引擎的运行时要求见包内 \`engine-manifest.json\` 的 \`runtimeCheck\`：JAVA_DEEP / AI_MEM 需 JDK 17+，PHP_SAST 需 PHP 8+，
NODE_SAST 需 Node 18+，CSHARP_SAST 需 .NET 8 Runtime，PYTHON_SAST 需 Python 3.9+，CPP_SAST 需 Python 3.12+ 并含 tree-sitter，
GO_DEEP 为自包含二进制。本包不含运行时。
EOF

write_manifest "$STAGING/MANIFEST.txt" engines-dist-release
printf 'engine_dist_version=%s\nplatform=%s\n' "$DIST_VERSION" "$DIST_PLATFORM" >>"$STAGING/MANIFEST.txt"

release_forbid_sensitive_files "$STAGING"
ARCHIVE="$DIST_DIR/${PKG_NAME}.tar.gz"
rm -f "$ARCHIVE" "${ARCHIVE}.sha256"
tar -czf "$ARCHIVE" -C "$DIST_DIR" "$PKG_NAME"
write_sha256_file "$ARCHIVE"
release_info "完成: $ARCHIVE"
release_info "      ${ARCHIVE}.sha256"
release_info "引擎镜像包（另由 pack-images-release.sh 产出）: ${IMAGES_TARBALL}"
