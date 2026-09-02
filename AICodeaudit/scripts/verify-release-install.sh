#!/bin/sh
# 验证 GitHub Release 两种安装包：结构、制品、Docker 构建/启动（standalone）
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

ROOT_DIR="$(release_root_dir)"
cd "$ROOT_DIR"

VERSION="$(resolve_release_version)"
DIST_DIR="$ROOT_DIR/Releases/dist"
NATIVE_TAR="$DIST_DIR/aicodeaudit-native-${VERSION}.tar.gz"
DOCKER_TAR="$DIST_DIR/aicodeaudit-docker-${VERSION}.tar.gz"
WORK="/tmp/aicodeaudit-verify-$$"
PASS=0
FAIL=0

ok() { PASS=$((PASS + 1)); printf '[PASS] %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '[FAIL] %s\n' "$1"; }

cleanup() {
  if [ -n "${WORK:-}" ] && [ -d "$WORK" ]; then
    if [ -f "$WORK/docker/.env" ] && command -v docker >/dev/null 2>&1; then
      (cd "$WORK/docker" && docker compose -f docker-compose.standalone.yml down -v 2>/dev/null) || true
    fi
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

need_file() {
  if [ -f "$1" ]; then
    ok "文件存在: $1"
  else
    bad "缺少文件: $1"
  fi
}

info() { release_info "$1"; }

# ── 确保制品已打包 ──
if [ ! -f "$NATIVE_TAR" ] || [ ! -f "$DOCKER_TAR" ]; then
  info "未找到 dist 制品，先执行 pack-all-releases.sh ..."
  sh "$SCRIPT_DIR/pack-all-releases.sh"
fi

mkdir -p "$WORK"

info "========== 1. 非 Docker (native) 包 =========="
NATIVE_DIR="$WORK/native"
mkdir -p "$NATIVE_DIR"
tar -xzf "$NATIVE_TAR" -C "$NATIVE_DIR"
PKG_NATIVE="$(find "$NATIVE_DIR" -maxdepth 1 -type d -name 'aicodeaudit-native-*' | head -n1)"
if [ -z "$PKG_NATIVE" ]; then
  bad "native 解压后未找到目录"
else
  ok "native 解压: $(basename "$PKG_NATIVE")"
fi

need_file "$PKG_NATIVE/INSTALL.md"
need_file "$PKG_NATIVE/backend/code-audit-backend.jar"
need_file "$PKG_NATIVE/frontend/index.html"
need_file "$PKG_NATIVE/config/application.properties.example"

if [ -x "$PKG_NATIVE/install/native/check-prereqs.sh" ]; then
  if sh "$PKG_NATIVE/install/native/check-prereqs.sh"; then
    ok "native check-prereqs.sh"
  else
    bad "native check-prereqs.sh（依赖未满足，见上）"
  fi
else
  bad "check-prereqs.sh 不可执行"
fi

if command -v java >/dev/null 2>&1; then
  if java -jar "$PKG_NATIVE/backend/code-audit-backend.jar" --help >/dev/null 2>&1; then
    ok "JAR 可执行 (--help)"
  else
    # Spring Boot 可能无 --help；尝试启动 15s 看是否仅为 DB 连接失败
    log="$WORK/native-boot.log"
    java -jar "$PKG_NATIVE/backend/code-audit-backend.jar" >"$log" 2>&1 &
    pid=$!
    sleep 12
    if kill "$pid" 2>/dev/null; then
      wait "$pid" 2>/dev/null || true
    fi
    if grep -qE 'Started .*Application|Tomcat started|license' "$log" 2>/dev/null; then
      ok "JAR 启动日志正常（可能因无 MySQL 随后退出）"
    elif grep -qiE 'Communications link failure|Connection refused|Access denied|neo4j' "$log" 2>/dev/null; then
      ok "JAR 能加载，仅数据库未连接（本机未装 DB 时属预期）"
    else
      bad "JAR 启动异常，见 $log"
      tail -n 20 "$log" 2>/dev/null || true
    fi
  fi
else
  bad "无 java，跳过 JAR 启动"
fi

info "========== 2. Docker 包结构与 Compose =========="
DOCKER_DIR="$WORK/docker"
mkdir -p "$DOCKER_DIR"
tar -xzf "$DOCKER_TAR" -C "$DOCKER_DIR"
PKG_DOCKER="$(find "$DOCKER_DIR" -maxdepth 1 -type d -name 'aicodeaudit-docker-*' | head -n1)"
if [ -z "$PKG_DOCKER" ]; then
  bad "docker 解压后未找到目录"
else
  ok "docker 解压: $(basename "$PKG_DOCKER")"
fi

need_file "$PKG_DOCKER/artifacts/backend/code-audit-backend.jar"
need_file "$PKG_DOCKER/artifacts/frontend/index.html"
need_file "$PKG_DOCKER/docker/backend.Dockerfile.release"
need_file "$PKG_DOCKER/docker/frontend.Dockerfile.release"
need_file "$PKG_DOCKER/install.sh"

if find "$PKG_DOCKER" -path '*/backend/src/*' 2>/dev/null | grep -q .; then
  bad "docker 包仍含 backend 源码"
else
  ok "docker 包无 backend 源码"
fi

if grep -q 'backend.Dockerfile.release' "$PKG_DOCKER/docker-compose.yml" 2>/dev/null \
  && grep -q 'frontend.Dockerfile.release' "$PKG_DOCKER/docker-compose.yml" 2>/dev/null; then
  ok "docker-compose.yml 指向 release Dockerfile"
else
  bad "docker-compose.yml 未指向 release Dockerfile"
fi

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  bad "Docker 不可用，跳过镜像构建与启动"
else
  cd "$PKG_DOCKER"
  cp .env.example .env
  # 测试用密码
  if grep -q '^MYSQL_ROOT_PASSWORD=' .env; then
    sed -i.bak 's/^MYSQL_ROOT_PASSWORD=.*/MYSQL_ROOT_PASSWORD=verify_test_mysql_pw/' .env 2>/dev/null \
      || sed -i '' 's/^MYSQL_ROOT_PASSWORD=.*/MYSQL_ROOT_PASSWORD=verify_test_mysql_pw/' .env
  fi
  if grep -q '^NEO4J_PASSWORD=' .env; then
    sed -i.bak 's/^NEO4J_PASSWORD=.*/NEO4J_PASSWORD=verify_test_neo4j_pw/' .env 2>/dev/null \
      || sed -i '' 's/^NEO4J_PASSWORD=.*/NEO4J_PASSWORD=verify_test_neo4j_pw/' .env
  fi
  rm -f .env.bak 2>/dev/null || true

  if docker compose -f docker-compose.standalone.yml config >/dev/null 2>&1; then
    ok "docker compose config (standalone)"
  else
    bad "docker compose config 失败"
    docker compose -f docker-compose.standalone.yml config 2>&1 | tail -n 15 || true
  fi

  info "构建 backend / frontend 镜像（release 制品）..."
  if docker compose -f docker-compose.standalone.yml build backend frontend 2>"$WORK/docker-build.log"; then
    ok "docker compose build backend frontend"
  else
    bad "docker compose build 失败，见 $WORK/docker-build.log"
    tail -n 25 "$WORK/docker-build.log" 2>/dev/null || true
  fi

  info "启动 standalone 栈（mysql + neo4j + backend + frontend）..."
  if docker compose -f docker-compose.standalone.yml up -d 2>>"$WORK/docker-build.log"; then
    ok "docker compose up -d"
  else
    bad "docker compose up 失败"
  fi

  if command -v curl >/dev/null 2>&1; then
    app_port="$(grep '^APP_PORT=' .env 2>/dev/null | cut -d= -f2)"
    app_port="${app_port:-8081}"
    i=1
    ready=0
    while [ "$i" -le 36 ]; do
      if curl -fsS -o /dev/null "http://127.0.0.1:${app_port}/api/license/status" 2>/dev/null; then
        ready=1
        break
      fi
      sleep 10
      i=$((i + 1))
    done
    if [ "$ready" -eq 1 ]; then
      ok "AICodeaudit API 就绪 http://127.0.0.1:${app_port}/api/license/status"
    else
      bad "300s 内 API 未就绪"
      docker compose -f docker-compose.standalone.yml ps 2>/dev/null || true
      docker compose -f docker-compose.standalone.yml logs backend --tail 30 2>/dev/null || true
    fi
  else
    bad "无 curl，跳过 HTTP 探测"
  fi

  docker compose -f docker-compose.standalone.yml down -v 2>/dev/null || true
  cd "$ROOT_DIR"
fi

info "========== 结果 =========="
info "通过: ${PASS}  失败: ${FAIL}"
if [ "$FAIL" -gt 0 ]; then
  exit 1
fi
exit 0
