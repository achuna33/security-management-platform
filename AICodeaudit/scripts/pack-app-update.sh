#!/usr/bin/env bash
# 按现有规则打包 AICodeaudit 应用更新包。
#
# 产物:
#   ../dist/aicodeaudit-app-update-<version>/
#   ../dist/aicodeaudit-app-update-<version>.tar.gz
#   ../dist/aicodeaudit-app-update-<version>.tar.gz.sha256
#
# 用法:
#   ./scripts/pack-app-update.sh
#   SKIP_BUILD=1 ./scripts/pack-app-update.sh
#   UPDATE_VERSION=20260806-1500 ./scripts/pack-app-update.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BACKEND_DIR="$ROOT_DIR/backend"
FRONTEND_DIR="$ROOT_DIR/frontend"
DIST_DIR="$(cd "$ROOT_DIR/.." && pwd)/dist"

VERSION="${UPDATE_VERSION:-${RELEASE_VERSION:-$(date +%Y%m%d-%H%M)}}"
PKG_NAME="aicodeaudit-app-update-${VERSION}"
STAGING="$DIST_DIR/$PKG_NAME"
SKIP_BUILD="${SKIP_BUILD:-0}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    err "需要命令: $1"
    exit 1
  }
}

run_mvn_jdk8() {
  if command -v jenv >/dev/null 2>&1; then
    (cd "$BACKEND_DIR" && jenv exec mvn "$@")
    return
  fi

  local jdk8_home="${JAVA_HOME_8:-}"
  if [ -z "$jdk8_home" ] && [ -d "$HOME/.jenv/versions/1.8" ]; then
    jdk8_home="$HOME/.jenv/versions/1.8"
  fi
  if [ -z "$jdk8_home" ]; then
    err "需要 JDK 8（jenv 或 JAVA_HOME_8）"
    exit 1
  fi
  (cd "$BACKEND_DIR" && JAVA_HOME="$jdk8_home" PATH="$jdk8_home/bin:$PATH" mvn "$@")
}

find_jar() {
  find "$BACKEND_DIR/target" -maxdepth 1 -type f -name 'code-audit-backend-*.jar' \
    ! -name '*.original' ! -name '*-sources.jar' -print -quit 2>/dev/null || true
}

build_frontend() {
  (
    cd "$FRONTEND_DIR"
    unset NPM_CONFIG_DEVDIR npm_config_devdir 2>/dev/null || true
    if [ -n "${NPM_CONFIG_CACHE:-}" ] \
      && printf '%s' "$NPM_CONFIG_CACHE" | grep -q 'cursor-sandbox-cache'; then
      unset NPM_CONFIG_CACHE npm_config_cache 2>/dev/null || true
    fi
    export npm_config_cache="${npm_config_cache:-$HOME/.npm}"
    if [ ! -d node_modules ]; then
      npm ci || npm install
    fi
    npm run build
  )
}

need_cmd tar
if [ "$SKIP_BUILD" != "1" ]; then
  need_cmd mvn
  need_cmd npm
  info "构建后端 JAR（JDK 8）..."
  run_mvn_jdk8 -q package -DskipTests -Dmaven.test.skip=true
  info "构建前端 dist..."
  build_frontend
else
  info "SKIP_BUILD=1，复用现有构建产物"
fi

JAR="$(find_jar)"
if [ -z "$JAR" ] || [ ! -f "$JAR" ]; then
  err "未找到后端 JAR: $BACKEND_DIR/target"
  exit 1
fi
if [ ! -f "$FRONTEND_DIR/dist/index.html" ]; then
  err "未找到前端构建产物: $FRONTEND_DIR/dist/index.html"
  exit 1
fi

rm -rf "$STAGING"
mkdir -p "$STAGING/backend" "$STAGING/frontend" "$STAGING/install/native/templates" \
  "$STAGING/install/native/lib"

cp "$JAR" "$STAGING/backend/code-audit-backend.jar"
cp -R "$FRONTEND_DIR/dist/." "$STAGING/frontend/"

# 与既有更新包保持一致：同步可能随应用调整的裸机 Dify/安装辅助脚本。
for file in start-dify.sh install-dify-baremetal.sh install-deps-baremetal.sh; do
  [ -f "$ROOT_DIR/install/native/$file" ] || continue
  cp "$ROOT_DIR/install/native/$file" "$STAGING/install/native/$file"
done
if [ -f "$ROOT_DIR/install/native/templates/dify-api.env.template" ]; then
  cp "$ROOT_DIR/install/native/templates/dify-api.env.template" \
    "$STAGING/install/native/templates/dify-api.env.template"
fi
for file in dify-public-host.sh dify-rootfs-runner.sh postgresql-rootfs.sh services.sh offline-packages.sh sync-credentials.sh; do
  [ -f "$ROOT_DIR/install/native/lib/$file" ] || continue
  cp "$ROOT_DIR/install/native/lib/$file" "$STAGING/install/native/lib/$file"
done

cat >"$STAGING/apply-update.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

INSTALL_ROOT="$(pwd)"
UPDATE_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -n "${1:-}" ] && UPDATE_SRC="$(cd "$1" && pwd)"

err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }
info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }

[ -f "$INSTALL_ROOT/start.sh" ] || [ -d "$INSTALL_ROOT/backend" ] || {
  err "请在 AICodeaudit 安装根目录执行"
  exit 1
}
[ -f "$UPDATE_SRC/backend/code-audit-backend.jar" ] || {
  err "缺少 backend/code-audit-backend.jar"
  exit 1
}
[ -f "$UPDATE_SRC/frontend/index.html" ] || {
  err "缺少 frontend/index.html"
  exit 1
}

mkdir -p "$INSTALL_ROOT/backend"
timestamp="$(date +%Y%m%d%H%M%S)"
if [ -f "$INSTALL_ROOT/backend/code-audit-backend.jar" ]; then
  cp -a "$INSTALL_ROOT/backend/code-audit-backend.jar" \
    "$INSTALL_ROOT/backend/code-audit-backend.jar.bak.$timestamp"
fi
cp -f "$UPDATE_SRC/backend/code-audit-backend.jar" \
  "$INSTALL_ROOT/backend/code-audit-backend.jar"

if [ -d "$INSTALL_ROOT/frontend" ]; then
  rm -rf "$INSTALL_ROOT/frontend.bak.$timestamp"
  mv "$INSTALL_ROOT/frontend" "$INSTALL_ROOT/frontend.bak.$timestamp"
fi
mkdir -p "$INSTALL_ROOT/frontend"
cp -R "$UPDATE_SRC/frontend/." "$INSTALL_ROOT/frontend/"

if [ -d "$INSTALL_ROOT/install/native" ] && [ -d "$UPDATE_SRC/install/native" ]; then
  info "同步 Dify/安装脚本补丁..."
  mkdir -p "$INSTALL_ROOT/install/native/templates" "$INSTALL_ROOT/install/native/lib"
  for file in start-dify.sh install-dify-baremetal.sh install-deps-baremetal.sh; do
    [ -f "$UPDATE_SRC/install/native/$file" ] || continue
    cp -f "$UPDATE_SRC/install/native/$file" "$INSTALL_ROOT/install/native/$file"
    chmod +x "$INSTALL_ROOT/install/native/$file" 2>/dev/null || true
  done
  if [ -f "$UPDATE_SRC/install/native/templates/dify-api.env.template" ]; then
    cp -f "$UPDATE_SRC/install/native/templates/dify-api.env.template" \
      "$INSTALL_ROOT/install/native/templates/dify-api.env.template"
  fi
  for file in dify-public-host.sh services.sh offline-packages.sh sync-credentials.sh; do
    [ -f "$UPDATE_SRC/install/native/lib/$file" ] || continue
    cp -f "$UPDATE_SRC/install/native/lib/$file" "$INSTALL_ROOT/install/native/lib/$file"
  done
fi

dify_env=""
for candidate in "$INSTALL_ROOT/dify/api/.env" "$INSTALL_ROOT/AICodeaudit/dify/api/.env"; do
  [ -f "$candidate" ] && dify_env="$candidate" && break
done
if [ -n "$dify_env" ] \
  && grep -qE '^CONSOLE_API_URL=http://(127\.0\.0\.1|localhost)' "$dify_env" 2>/dev/null; then
  warn "检测到 $dify_env 中 CONSOLE_API_URL 仍为 127.0.0.1/localhost"
  warn "请改为实际访问地址后重启 Dify"
fi

if [ -x "$INSTALL_ROOT/install/native/restart.sh" ]; then
  info "重启服务..."
  bash "$INSTALL_ROOT/install/native/restart.sh" || true
elif [ -x "$INSTALL_ROOT/install/native/start-native.sh" ]; then
  bash "$INSTALL_ROOT/install/native/stop-native.sh" 2>/dev/null || true
  bash "$INSTALL_ROOT/install/native/start-native.sh" || true
fi

info "前后端更新完成"
EOF
chmod +x "$STAGING/apply-update.sh"

GIT_SHA="unknown"
if git -C "$ROOT_DIR" rev-parse --short HEAD >/dev/null 2>&1; then
  GIT_SHA="$(git -C "$ROOT_DIR" rev-parse --short HEAD)"
fi
BUILD_TIME="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
cat >"$STAGING/APPLY.md" <<EOF
# AICodeaudit 应用更新包

包名: ${PKG_NAME}
构建时间: ${BUILD_TIME}
源码提交: ${GIT_SHA}

## 更新内容

- 后端应用：\`backend/code-audit-backend.jar\`
- 前端静态资源：\`frontend/\`
- 裸机安装场景的 Dify/安装辅助脚本补丁

更新脚本会自动备份原后端 JAR 为
\`backend/code-audit-backend.jar.bak.<时间戳>\`，并将原前端目录备份为
\`frontend.bak.<时间戳>\`。

## 更新步骤

在目标服务器执行：

\`\`\`bash
# 1. 校验文件完整性（校验值见同目录 .sha256 文件）
sha256sum ${PKG_NAME}.tar.gz

# 2. 解压更新包
tar -xzf ${PKG_NAME}.tar.gz

# 3. 进入已安装的 AICodeaudit 根目录后执行更新脚本
cd /path/to/AICodeaudit
bash /path/to/${PKG_NAME}/apply-update.sh
\`\`\`

也可以显式指定更新包目录：

\`\`\`bash
cd /path/to/AICodeaudit
bash /path/to/${PKG_NAME}/apply-update.sh /path/to/${PKG_NAME}
\`\`\`

脚本会覆盖后端和前端，尝试同步裸机 Dify 脚本，并重启服务。Docker 安装版不使用此更新脚本，请通过对应的 Docker 发布包升级。

## 回滚

停止服务后，将 \`backend/code-audit-backend.jar.bak.<时间戳>\` 恢复为
\`backend/code-audit-backend.jar\`，并将对应的 \`frontend.bak.<时间戳>\` 恢复为
\`frontend/\`，再执行 \`install/native/start-native.sh\`。
EOF

ARCHIVE="$DIST_DIR/${PKG_NAME}.tar.gz"
rm -f "$ARCHIVE" "${ARCHIVE}.sha256"
tar -czf "$ARCHIVE" -C "$DIST_DIR" "$PKG_NAME"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$ARCHIVE" | awk '{print $1}' >"${ARCHIVE}.sha256"
else
  shasum -a 256 "$ARCHIVE" | awk '{print $1}' >"${ARCHIVE}.sha256"
fi

SIZE="$(du -h "$ARCHIVE" | awk '{print $1}')"
info "完成: $ARCHIVE (${SIZE})"
info "      ${ARCHIVE}.sha256"
