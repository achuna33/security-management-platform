#!/usr/bin/env bash
# 按现有规则打包漏洞管理平台应用更新包。
#
# 产物:
#   ../dist/vuln-ops-app-update-<version>/
#   ../dist/vuln-ops-app-update-<version>.tar.gz
#   ../dist/vuln-ops-app-update-<version>.tar.gz.sha256
#
# 用法:
#   ./scripts/pack-app-update.sh
#   SKIP_BUILD=1 ./scripts/pack-app-update.sh
#   UPDATE_VERSION=20260806-1800 ./scripts/pack-app-update.sh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$ROOT_DIR/backend-java"
FRONTEND_DIR="$ROOT_DIR/frontend"
DIST_DIR="$(cd "$ROOT_DIR/.." && pwd)/dist"

VERSION="${UPDATE_VERSION:-${RELEASE_VERSION:-$(date +%Y%m%d-%H%M)}}"
PKG_NAME="vuln-ops-app-update-${VERSION}"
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
  if [ -f "$BACKEND_DIR/target/vulnerability-management-platform.jar" ]; then
    printf '%s\n' "$BACKEND_DIR/target/vulnerability-management-platform.jar"
    return
  fi
  find "$BACKEND_DIR/target" -maxdepth 1 -type f -name '*.jar' \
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
if [ ! -f "$ROOT_DIR/scripts/offline/config/nginx-vuln-ops.conf.template" ]; then
  err "未找到 Nginx 配置模板"
  exit 1
fi

rm -rf "$STAGING"
mkdir -p "$STAGING/app" "$STAGING/web" "$STAGING/config"

cp "$JAR" "$STAGING/app/vulnerability-management-platform.jar"
cp -R "$FRONTEND_DIR/dist/." "$STAGING/web/"
cp "$ROOT_DIR/scripts/offline/config/nginx-vuln-ops.conf.template" \
  "$STAGING/config/nginx-vuln-ops.conf.template"

cat >"$STAGING/apply-update.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

INSTALL_ROOT="$(pwd)"
UPDATE_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ "${1:-}" != "" ] && UPDATE_SRC="$(cd "$1" && pwd)"

err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }
info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }

[ -f "$INSTALL_ROOT/start.sh" ] || {
  err "请在安装根目录执行（需有 start.sh）"
  exit 1
}
[ -f "$UPDATE_SRC/app/vulnerability-management-platform.jar" ] || {
  err "缺少 app/vulnerability-management-platform.jar"
  exit 1
}
[ -f "$UPDATE_SRC/web/index.html" ] || {
  err "缺少 web/index.html"
  exit 1
}

if [ -f "$INSTALL_ROOT/logs/app.pid" ]; then
  info "停止应用..."
  old="$(cat "$INSTALL_ROOT/logs/app.pid" 2>/dev/null || true)"
  if [ -n "${old:-}" ] && kill -0 "$old" 2>/dev/null; then
    kill "$old" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      kill -0 "$old" 2>/dev/null || break
      sleep 1
    done
    kill -9 "$old" 2>/dev/null || true
  fi
  rm -f "$INSTALL_ROOT/logs/app.pid"
else
  pkill -f "vulnerability-management-platform.jar" 2>/dev/null || true
fi

mkdir -p "$INSTALL_ROOT/app"
ts="$(date +%Y%m%d%H%M%S)"
if [ -f "$INSTALL_ROOT/app/vulnerability-management-platform.jar" ]; then
  cp -a "$INSTALL_ROOT/app/vulnerability-management-platform.jar" \
    "$INSTALL_ROOT/app/vulnerability-management-platform.jar.bak.$ts"
fi
cp -f "$UPDATE_SRC/app/vulnerability-management-platform.jar" \
  "$INSTALL_ROOT/app/vulnerability-management-platform.jar"

if [ -d "$INSTALL_ROOT/web" ]; then
  rm -rf "$INSTALL_ROOT/web.bak.$ts"
  mv "$INSTALL_ROOT/web" "$INSTALL_ROOT/web.bak.$ts"
fi
mkdir -p "$INSTALL_ROOT/web"
cp -R "$UPDATE_SRC/web/." "$INSTALL_ROOT/web/"
mkdir -p "$INSTALL_ROOT/web/vuln-ops-app"
(
  cd "$INSTALL_ROOT/web/vuln-ops-app"
  ln -sfn ../assets assets
  ln -sfn ../index.html index.html
  ln -sfn ../vite.svg vite.svg
)

if [ -f "$UPDATE_SRC/config/nginx-vuln-ops.conf.template" ]; then
  mkdir -p "$INSTALL_ROOT/config"
  cp -f "$UPDATE_SRC/config/nginx-vuln-ops.conf.template" \
    "$INSTALL_ROOT/config/nginx-vuln-ops.conf.template"
fi

patch_live_nginx_conf() {
  local conf="$1"
  [ -f "$conf" ] || return 1
  if grep -qE 'location[[:space:]]+/api/' "$conf" \
    && ! grep -qE 'location[[:space:]]+\^~[[:space:]]+/api/' "$conf"; then
    info "修复 $conf: location /api/ -> location ^~ /api/"
    sed -i.bak-apifix -E 's|location[[:space:]]+/api/|location ^~ /api/|g' "$conf"
  fi
  if ! grep -q 'location ^~ /vuln-ops-app/' "$conf" 2>/dev/null; then
    warn "向 $conf 注入 /vuln-ops-app/ rewrite"
    local tmp="${conf}.tmp.$$"
    awk '
      /location \/ \{/ && !done {
        print "    location ^~ /vuln-ops-app/ {"
        print "        rewrite ^/vuln-ops-app/(.*)$ /$1 break;"
        print "        try_files $uri $uri/ /index.html;"
        print "    }"
        print ""
        done=1
      }
      { print }
    ' "$conf" >"$tmp" && mv "$tmp" "$conf"
  fi
  return 0
}

if [ -x "$INSTALL_ROOT/bin/nginx.sh" ]; then
  info "重新生成并重载 Nginx..."
  bash "$INSTALL_ROOT/bin/nginx.sh" conf 2>/dev/null || true
  patch_live_nginx_conf "$INSTALL_ROOT/runtime/nginx/conf/conf.d/vuln-ops.conf" || true
  bash "$INSTALL_ROOT/bin/nginx.sh" reload 2>/dev/null \
    || {
      bash "$INSTALL_ROOT/bin/nginx.sh" stop 2>/dev/null || true
      bash "$INSTALL_ROOT/bin/nginx.sh" start 2>/dev/null || true
    }
else
  patch_live_nginx_conf "$INSTALL_ROOT/runtime/nginx/conf/conf.d/vuln-ops.conf" || true
fi

info "启动应用..."
bash "$INSTALL_ROOT/start.sh" --app-only 2>/dev/null || bash "$INSTALL_ROOT/start.sh"
info "更新完成"
EOF
chmod +x "$STAGING/apply-update.sh"

GIT_SHA="unknown"
if git -C "$ROOT_DIR/.." rev-parse --short HEAD >/dev/null 2>&1; then
  GIT_SHA="$(git -C "$ROOT_DIR/.." rev-parse --short HEAD)"
fi
BUILD_TIME="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
cat >"$STAGING/APPLY.md" <<EOF
# 漏洞管理平台 - 应用更新包（前后端 + Nginx 图片路径修复）

包名: ${PKG_NAME}
构建时间: ${BUILD_TIME}
源码提交: ${GIT_SHA}

含：应用 JAR、前端静态文件、Nginx 配置模板，以及自动停止、备份、替换、重载和启动脚本。

\`\`\`bash
tar -xzf ${PKG_NAME}.tar.gz
cd /path/to/vuln-ops-offline-xxx
bash /path/to/${PKG_NAME}/apply-update.sh
\`\`\`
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
