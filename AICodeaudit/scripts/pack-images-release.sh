#!/bin/sh
# 构建并导出镜像版发布包所需的全部镜像（docker save），产出两个 tar.gz：
#
#   aicodeaudit-backend-images-<version>-<os>-<arch>.tar.gz   后端程序
#     backend / frontend / frontend-integrated / security-agent-verifier /
#     vuln-ops-backend / vuln-ops-frontend + mysql / neo4j / minio / redis
#   aicodeaudit-engines-images-<version>-<os>-<arch>.tar.gz   引擎程序
#     go / java-analysis / ai-audit / php / node / csharp / python / cpp 八个 worker
#
# 后端、前端、漏洞运营镜像用发布 Dockerfile（docker/*.Dockerfile.release）+ build-release.sh
# 的预构建产物；引擎镜像与 security-agent-verifier 用各目录现有的 Dockerfile（与 CI
# 基准测试同一套）。镜像在哪个架构的机器上构建，文件名就标哪个平台。
#
# 前置：sh scripts/build-release.sh 已产出 Releases/<version>/。
#
# 环境变量：
#   SKIP_BUILD=1     不构建/拉取，只导出已有镜像（本地调试）
#   SKIP_ENGINES=1   只产出后端镜像包
#   MINIO_IMAGE=     固定版本的 minio 镜像（CI 用 scripts/resolve-minio-image.sh 解析）
#   GZIP_LEVEL=      docker save 流的压缩级别（缺省 6）
#   IMAGE_PLATFORM=  覆盖文件名中的平台标识（缺省取本机 docker daemon 平台）
set -eu

# dash 不支持 pipefail；bash 下启用，使 docker save 中途失败时整条管道失败（否则 gzip 仍返回 0）
if (set -o pipefail) 2>/dev/null; then
  set -o pipefail
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

ROOT_DIR="$(release_root_dir)"
cd "$ROOT_DIR"

VERSION="$(resolve_release_version)"
BUILD_DIR="$ROOT_DIR/Releases/$VERSION"
DIST_DIR="$ROOT_DIR/Releases/dist"
VULN_OPS_DIR="$ROOT_DIR/../code-audit-report-system"
MINIO_IMAGE="${MINIO_IMAGE:-minio/minio:latest}"
GZIP_LEVEL="${GZIP_LEVEL:-6}"
IMAGE_PLATFORM="$(release_image_platform)"
GIT_SHA="$(release_git_sha "$ROOT_DIR")"
SKIP_BUILD="${SKIP_BUILD:-0}"

# 名称不含 tag；tag 统一为 VERSION（与 docker-compose.release*.yml 中的引用一致）
BACKEND_IMAGES="aicodeaudit/backend aicodeaudit/frontend aicodeaudit/frontend-integrated \
aicodeaudit/security-agent-verifier aicodeaudit/vuln-ops-backend aicodeaudit/vuln-ops-frontend"
THIRD_PARTY_IMAGES="mysql:8.0 neo4j:5.26-community $MINIO_IMAGE redis:7-alpine"
ENGINE_IMAGES="aicodeaudit/go-analysis-worker aicodeaudit/java-analysis-worker \
aicodeaudit/ai-audit-worker aicodeaudit/php-analysis-worker aicodeaudit/node-analysis-worker \
aicodeaudit/csharp-analysis-worker aicodeaudit/python-analysis-worker aicodeaudit/cpp-analysis-worker"

tag() { printf '%s:%s' "$1" "$VERSION"; }

require_file() {
  if [ ! -f "$1" ]; then
    release_err "缺少预构建产物: $1（请先执行 sh scripts/build-release.sh）"
    exit 1
  fi
}

build_image() {
  # build_image <镜像名（不含 tag）> <context> [docker build 额外参数...]
  _name="$1"
  _ctx="$2"
  shift 2
  release_info "构建镜像: $(tag "$_name")"
  # shellcheck disable=SC2086
  docker build -t "$(tag "$_name")" \
    --label "org.opencontainers.image.version=${VERSION}" \
    --label "org.opencontainers.image.revision=${GIT_SHA}" \
    "$@" "$_ctx" >/dev/null
}

pull_image() {
  release_info "拉取镜像: $1"
  docker pull -q "$1" >/dev/null
}

# 组装发布 Dockerfile 的构建上下文（Dockerfile 内 COPY 路径相对包根：
# artifacts/ scripts/ docker/）
prepare_backend_context() {
  require_file "$BUILD_DIR/backend/code-audit-backend.jar"
  require_file "$BUILD_DIR/frontend/index.html"
  ctx="$BUILD_DIR/image-ctx"
  rm -rf "$ctx"
  mkdir -p "$ctx/artifacts" "$ctx/scripts" "$ctx/docker/backend" "$ctx/docker/nginx"
  cp "$ROOT_DIR/docker/backend.Dockerfile.release" "$ctx/Dockerfile.backend"
  cp "$ROOT_DIR/docker/frontend.Dockerfile.release" "$ctx/Dockerfile.frontend"
  cp "$ROOT_DIR/docker/frontend.Dockerfile.release.integrated" "$ctx/Dockerfile.frontend-integrated"
  cp "$ROOT_DIR/docker/backend/entrypoint.sh" "$ctx/docker/backend/entrypoint.sh"
  cp "$ROOT_DIR/docker/nginx/default.conf" "$ctx/docker/nginx/default.conf"
  cp "$ROOT_DIR/docker/nginx/default.integrated.conf" "$ctx/docker/nginx/default.integrated.conf"
  cp "$ROOT_DIR/scripts/install-codeql.sh" "$ctx/scripts/install-codeql.sh"
  cp -R "$BUILD_DIR/backend" "$ctx/artifacts/backend"
  cp -R "$BUILD_DIR/frontend" "$ctx/artifacts/frontend"
}

prepare_vuln_ops_context() {
  require_file "$BUILD_DIR/vuln-ops-backend/vuln-ops-backend.jar"
  require_file "$BUILD_DIR/vuln-ops-frontend/index.html"
  if [ ! -f "$VULN_OPS_DIR/docker/backend.Dockerfile.release" ] || \
     [ ! -f "$VULN_OPS_DIR/docker/frontend.Dockerfile.release" ] || \
     [ ! -f "$VULN_OPS_DIR/docker/nginx-frontend.conf" ]; then
    release_err "缺少漏洞运营发布 Dockerfile: $VULN_OPS_DIR/docker/"
    exit 1
  fi
  vctx="$BUILD_DIR/image-ctx-vuln-ops"
  rm -rf "$vctx"
  mkdir -p "$vctx/docker" "$vctx/artifacts/vuln-ops-backend" "$vctx/artifacts/vuln-ops-frontend"
  cp "$VULN_OPS_DIR/docker/backend.Dockerfile.release" "$vctx/Dockerfile.backend"
  cp "$VULN_OPS_DIR/docker/frontend.Dockerfile.release" "$vctx/Dockerfile.frontend"
  cp "$VULN_OPS_DIR/docker/nginx-frontend.conf" "$vctx/docker/nginx-frontend.conf"
  cp "$BUILD_DIR/vuln-ops-backend/vuln-ops-backend.jar" "$vctx/artifacts/vuln-ops-backend/"
  cp -R "$BUILD_DIR/vuln-ops-frontend/." "$vctx/artifacts/vuln-ops-frontend/"
  VULN_OPS_CTX="$vctx"
}

# docker save | gzip 导出；同时写 <输出>.images.txt（镜像引用 + 本地 image id）供追溯
save_images() {
  # save_images <输出 tar.gz> <镜像引用...>
  out="$1"
  shift
  refs=""
  for ref in "$@"; do
    if ! docker image inspect "$ref" >/dev/null 2>&1; then
      release_err "镜像不存在，无法导出: $ref"
      exit 1
    fi
    refs="$refs $ref"
  done
  release_info "导出 $(($#)) 个镜像 -> $(basename "$out")（docker save | gzip -${GZIP_LEVEL}，需要数分钟）"
  # shellcheck disable=SC2086
  docker save $refs | gzip -"${GZIP_LEVEL}" >"$out"
  write_sha256_file "$out"
  : >"${out}.images.txt"
  for ref in "$@"; do
    printf '%s %s\n' "$ref" "$(docker image inspect --format '{{.Id}}' "$ref")" >>"${out}.images.txt"
  done
  release_info "完成: ${out}（$(du -h "$out" | awk '{print $1}')）"
  release_info "      ${out}.sha256 / ${out}.images.txt"
}

command -v docker >/dev/null 2>&1 || { release_err "需要 docker"; exit 1; }
if [ ! -d "$BUILD_DIR" ]; then
  release_err "未找到构建目录 ${BUILD_DIR}（请先执行 sh scripts/build-release.sh）"
  exit 1
fi
mkdir -p "$DIST_DIR"

release_info "镜像打包 v${VERSION}（平台 ${IMAGE_PLATFORM}）"

# ── 后端程序镜像 ────────────────────────────────────────────────
if [ "$SKIP_BUILD" != "1" ]; then
  prepare_backend_context
  prepare_vuln_ops_context
  build_image aicodeaudit/backend "$ctx" -f "$ctx/Dockerfile.backend"
  build_image aicodeaudit/frontend "$ctx" -f "$ctx/Dockerfile.frontend"
  build_image aicodeaudit/frontend-integrated "$ctx" -f "$ctx/Dockerfile.frontend-integrated"
  build_image aicodeaudit/security-agent-verifier "$ROOT_DIR/security-agent-verifier"
  build_image aicodeaudit/vuln-ops-backend "$VULN_OPS_CTX" -f "$VULN_OPS_CTX/Dockerfile.backend"
  build_image aicodeaudit/vuln-ops-frontend "$VULN_OPS_CTX" -f "$VULN_OPS_CTX/Dockerfile.frontend"
  for img in $THIRD_PARTY_IMAGES; do
    pull_image "$img"
  done
fi

backend_refs=""
for name in $BACKEND_IMAGES; do
  backend_refs="$backend_refs $(tag "$name")"
done
# shellcheck disable=SC2086
save_images "$DIST_DIR/aicodeaudit-backend-images-${VERSION}-${IMAGE_PLATFORM}.tar.gz" \
  $backend_refs $THIRD_PARTY_IMAGES

# ── 引擎程序镜像 ────────────────────────────────────────────────
if [ "${SKIP_ENGINES:-0}" = "1" ]; then
  release_info "SKIP_ENGINES=1：跳过引擎镜像包"
  exit 0
fi

if [ "$SKIP_BUILD" != "1" ]; then
  for name in $ENGINE_IMAGES; do
    dir="${name#aicodeaudit/}"
    if [ ! -f "$ROOT_DIR/$dir/Dockerfile" ]; then
      release_err "缺少引擎 Dockerfile: $dir/Dockerfile"
      exit 1
    fi
    build_image "$name" "$ROOT_DIR/$dir"
  done
fi

engine_refs=""
for name in $ENGINE_IMAGES; do
  engine_refs="$engine_refs $(tag "$name")"
done
# shellcheck disable=SC2086
save_images "$DIST_DIR/aicodeaudit-engines-images-${VERSION}-${IMAGE_PLATFORM}.tar.gz" \
  $engine_refs

release_info "镜像打包完成：后端镜像包 + 引擎镜像包已输出到 $DIST_DIR"
