#!/bin/sh
# 打包「安全综合管理平台」生产 Docker 一键安装包（AICodeaudit + 漏洞运营，Standalone）
# 产出: dist/security-platform-docker-<version>.tar.gz
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
AIC_DIR="$ROOT_DIR/AICodeaudit"
VULN_DIR="$ROOT_DIR/code-audit-report-system"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

VERSION="${RELEASE_VERSION:-$(date +%Y%m%d)}"
DIST_DIR="$ROOT_DIR/dist"
PKG_NAME="security-platform-docker-${VERSION}"
STAGING="$DIST_DIR/$PKG_NAME"
AIC_STAGING="$STAGING/AICodeaudit"
VULN_STAGING="$STAGING/code-audit-report-system"

run_mvn_jdk8() {
  dir="$1"
  shift
  if command -v jenv >/dev/null 2>&1; then
    (cd "$dir" && jenv exec mvn "$@")
  else
    jdk8_home="${JAVA_HOME_8:-}"
    if [ -z "$jdk8_home" ] && [ -d "$HOME/.jenv/versions/1.8" ]; then
      jdk8_home="$HOME/.jenv/versions/1.8"
    fi
    if [ -z "$jdk8_home" ]; then
      err "需要 JDK 8（jenv 或 JAVA_HOME_8）"
      exit 1
    fi
    (cd "$dir" && JAVA_HOME="$jdk8_home" PATH="$jdk8_home/bin:$PATH" mvn "$@")
  fi
}

find_aic_jar() {
  ls "$AIC_DIR"/backend/target/code-audit-backend-*.jar 2>/dev/null | grep -v '\.original$' | head -n1 || true
}

find_vuln_jar() {
  if [ -f "$VULN_DIR/backend-java/target/vulnerability-management-platform.jar" ]; then
    echo "$VULN_DIR/backend-java/target/vulnerability-management-platform.jar"
    return
  fi
  ls "$VULN_DIR"/backend-java/target/*.jar 2>/dev/null | grep -v '\.original$' | grep -v sources | head -n1 || true
}

npm_build_frontend() {
  dir="$1"
  (
    cd "$dir"
    # 规避 Cursor 沙箱注入的异常 npm 配置
    unset NPM_CONFIG_DEVDIR npm_config_devdir 2>/dev/null || true
    if [ -n "${NPM_CONFIG_CACHE:-}" ] && echo "$NPM_CONFIG_CACHE" | grep -q 'cursor-sandbox-cache'; then
      unset NPM_CONFIG_CACHE npm_config_cache 2>/dev/null || true
    fi
    export npm_config_cache="${npm_config_cache:-$HOME/.npm}"
    # node_modules 不完整时强制重装（例如缺 vite）
    if [ ! -x node_modules/.bin/vite ] && [ ! -d node_modules/vite ]; then
      info "前端依赖不完整，执行 npm ci: $dir"
      rm -rf node_modules
      npm ci || npm install
    elif [ ! -d node_modules ]; then
      npm ci || npm install
    else
      info "复用已有 node_modules: $dir"
    fi
    npm run build
  )
}

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    err "需要命令: $1"
    exit 1
  fi
}

need_cmd mvn
need_cmd npm
need_cmd tar

info "安全综合管理平台生产打包 -> ${PKG_NAME}.tar.gz"
info "版本: ${VERSION}"

# ── 构建 ──
if [ "${SKIP_BUILD:-0}" != "1" ]; then
  info "构建 AICodeaudit 后端 (JDK 8) ..."
  run_mvn_jdk8 "$AIC_DIR/backend" -q package -DskipTests -Dmaven.test.skip=true

  AIC_JAR="$(find_aic_jar)"
  if [ -z "$AIC_JAR" ] || [ ! -f "$AIC_JAR" ]; then
    err "未找到 AICodeaudit backend JAR"
    exit 1
  fi

  info "构建 AICodeaudit 前端 ..."
  npm_build_frontend "$AIC_DIR/frontend"
  if [ ! -f "$AIC_DIR/frontend/dist/index.html" ]; then
    err "未找到 AICodeaudit frontend/dist"
    exit 1
  fi

  info "构建漏洞运营后端 (JDK 8) ..."
  run_mvn_jdk8 "$VULN_DIR/backend-java" -q package -DskipTests -Dmaven.test.skip=true

  VULN_JAR="$(find_vuln_jar)"
  if [ -z "${VULN_JAR:-}" ] || [ ! -f "$VULN_JAR" ]; then
    err "未找到漏洞运营 backend JAR"
    exit 1
  fi

  info "构建漏洞运营前端 ..."
  npm_build_frontend "$VULN_DIR/frontend"
  if [ ! -f "$VULN_DIR/frontend/dist/index.html" ]; then
    err "未找到漏洞运营 frontend/dist"
    exit 1
  fi
else
  AIC_JAR="$(find_aic_jar)"
  VULN_JAR="$(find_vuln_jar)"
  if [ -z "${AIC_JAR:-}" ] || [ ! -f "$AIC_JAR" ]; then
    err "SKIP_BUILD=1 但未找到 AICodeaudit JAR"
    exit 1
  fi
  if [ -z "${VULN_JAR:-}" ] || [ ! -f "$VULN_JAR" ]; then
    err "SKIP_BUILD=1 但未找到漏洞运营 JAR"
    exit 1
  fi
  if [ ! -f "$AIC_DIR/frontend/dist/index.html" ] || [ ! -f "$VULN_DIR/frontend/dist/index.html" ]; then
    err "SKIP_BUILD=1 但前端 dist 不完整"
    exit 1
  fi
fi

info "组装发布目录 ..."
rm -rf "$STAGING"
mkdir -p \
  "$AIC_STAGING/install/docker" \
  "$AIC_STAGING/install" \
  "$AIC_STAGING/docker/backend" \
  "$AIC_STAGING/docker/nginx" \
  "$AIC_STAGING/docker/mysql" \
  "$AIC_STAGING/artifacts/backend" \
  "$AIC_STAGING/artifacts/frontend" \
  "$AIC_STAGING/scripts" \
  "$AIC_STAGING/docs" \
  "$AIC_STAGING/third-party" \
  "$AIC_STAGING/tools" \
  "$VULN_STAGING/docker" \
  "$VULN_STAGING/artifacts/vuln-ops-backend" \
  "$VULN_STAGING/artifacts/vuln-ops-frontend"

# AICodeaudit 根脚本与 compose
for f in docker-compose.yml docker-compose.standalone.yml .env.example \
  install.sh start.sh stop.sh status.sh install.bat start.bat stop.bat status.bat; do
  if [ -f "$AIC_DIR/$f" ]; then
    cp "$AIC_DIR/$f" "$AIC_STAGING/"
    chmod +x "$AIC_STAGING/$f" 2>/dev/null || true
  fi
done

# compose 指向 release Dockerfile（预构建制品；先替换更具体的路径，避免 .release 被二次改写）
sed \
  -e 's|dockerfile: docker/backend.Dockerfile.standalone|dockerfile: docker/backend.Dockerfile.release|' \
  -e 's|dockerfile: docker/frontend.Dockerfile.standalone|dockerfile: docker/frontend.Dockerfile.release.integrated|' \
  -e 's|dockerfile: backend/Dockerfile|dockerfile: docker/backend.Dockerfile.release|' \
  -e 's|dockerfile: frontend/Dockerfile|dockerfile: docker/frontend.Dockerfile.release|' \
  "$AIC_DIR/docker-compose.yml" >"$AIC_STAGING/docker-compose.yml"

sed \
  -e 's|dockerfile: docker/backend.Dockerfile.standalone|dockerfile: docker/backend.Dockerfile.release|' \
  -e 's|dockerfile: docker/frontend.Dockerfile.standalone|dockerfile: docker/frontend.Dockerfile.release.integrated|' \
  -e 's|dockerfile: docker/backend.Dockerfile$|dockerfile: docker/backend.Dockerfile.release|' \
  -e 's|dockerfile: docker/frontend.Dockerfile$|dockerfile: docker/frontend.Dockerfile.release|' \
  "$AIC_DIR/docker-compose.standalone.yml" >"$AIC_STAGING/docker-compose.standalone.yml"

# 默认 standalone（一键生产，不含 Dify）
if grep -q '^# COMPOSE_MODE=standalone' "$AIC_STAGING/.env.example" 2>/dev/null; then
  sed -i.bak 's/^# COMPOSE_MODE=standalone/COMPOSE_MODE=standalone/' "$AIC_STAGING/.env.example" && rm -f "$AIC_STAGING/.env.example.bak"
elif ! grep -q '^COMPOSE_MODE=' "$AIC_STAGING/.env.example" 2>/dev/null; then
  printf '\nCOMPOSE_MODE=standalone\n' >>"$AIC_STAGING/.env.example"
fi

# 安装脚本与文档
cp "$AIC_DIR/install/README.md" "$AIC_STAGING/install/" 2>/dev/null || true
cp "$AIC_DIR/install/STRUCTURE.md" "$AIC_STAGING/install/" 2>/dev/null || true
cp "$AIC_DIR/install/ISSUES.md" "$AIC_STAGING/install/" 2>/dev/null || true
cp "$AIC_DIR/install/docker/"*.sh "$AIC_STAGING/install/docker/" 2>/dev/null || true
cp "$AIC_DIR/install/docker/"*.bat "$AIC_STAGING/install/docker/" 2>/dev/null || true
cp "$AIC_DIR/install/docker/ISSUES.md" "$AIC_STAGING/install/docker/" 2>/dev/null || true
chmod +x "$AIC_STAGING/install/docker/"*.sh 2>/dev/null || true

cp "$AIC_DIR/docs/docker.md" "$AIC_STAGING/docs/" 2>/dev/null || true
cp "$AIC_DIR/docs/installation.md" "$AIC_STAGING/docs/" 2>/dev/null || true
if [ -f "$ROOT_DIR/docs/same-machine-integration.md" ]; then
  mkdir -p "$STAGING/docs"
  cp "$ROOT_DIR/docs/same-machine-integration.md" "$STAGING/docs/"
fi

# Docker 构建文件
cp "$AIC_DIR/docker/backend.Dockerfile.release" "$AIC_STAGING/docker/"
cp "$AIC_DIR/docker/frontend.Dockerfile.release" "$AIC_STAGING/docker/"
cp "$AIC_DIR/docker/frontend.Dockerfile.release.integrated" "$AIC_STAGING/docker/"
cp "$AIC_DIR/docker/backend/entrypoint.sh" "$AIC_STAGING/docker/backend/"
cp "$AIC_DIR/docker/nginx/default.conf" "$AIC_STAGING/docker/nginx/"
cp "$AIC_DIR/docker/nginx/default.integrated.conf" "$AIC_STAGING/docker/nginx/"
cp "$AIC_DIR/docker/mysql/init-vuln-ops-db.sql" "$AIC_STAGING/docker/mysql/"
cp "$AIC_DIR/scripts/install-codeql.sh" "$AIC_STAGING/scripts/"
chmod +x "$AIC_STAGING/scripts/install-codeql.sh" "$AIC_STAGING/docker/backend/entrypoint.sh"

# 制品
cp "$AIC_JAR" "$AIC_STAGING/artifacts/backend/code-audit-backend.jar"
# shellcheck disable=SC2086
cp -R "$AIC_DIR/frontend/dist/"* "$AIC_STAGING/artifacts/frontend/"

# 漏洞运营（sibling，供 compose context: ../code-audit-report-system）
cp "$VULN_DIR/docker/backend.Dockerfile.release" "$VULN_STAGING/docker/"
cp "$VULN_DIR/docker/frontend.Dockerfile.release" "$VULN_STAGING/docker/"
cp "$VULN_DIR/docker/nginx-frontend.conf" "$VULN_STAGING/docker/"
cp "$VULN_JAR" "$VULN_STAGING/artifacts/vuln-ops-backend/vuln-ops-backend.jar"
# shellcheck disable=SC2086
cp -R "$VULN_DIR/frontend/dist/"* "$VULN_STAGING/artifacts/vuln-ops-frontend/"
if [ -f "$VULN_DIR/.env.example" ]; then
  cp "$VULN_DIR/.env.example" "$VULN_STAGING/"
fi

touch "$AIC_STAGING/third-party/.gitkeep" "$AIC_STAGING/tools/.gitkeep"

# 根目录一键入口
cat >"$STAGING/install.sh" <<'EOF'
#!/bin/sh
# 安全综合管理平台一键安装（Standalone：AI 代码审计 + 漏洞运营）
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT/AICodeaudit"
chmod +x install.sh start.sh stop.sh status.sh 2>/dev/null || true
exec ./install.sh --standalone "$@"
EOF

cat >"$STAGING/start.sh" <<'EOF'
#!/bin/sh
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT/AICodeaudit"
exec ./start.sh "$@"
EOF

cat >"$STAGING/stop.sh" <<'EOF'
#!/bin/sh
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT/AICodeaudit"
exec ./stop.sh "$@"
EOF

cat >"$STAGING/status.sh" <<'EOF'
#!/bin/sh
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT/AICodeaudit"
exec ./status.sh "$@"
EOF

chmod +x "$STAGING/install.sh" "$STAGING/start.sh" "$STAGING/stop.sh" "$STAGING/status.sh"

GIT_SHA="unknown"
if command -v git >/dev/null 2>&1 && git -C "$ROOT_DIR" rev-parse --short HEAD >/dev/null 2>&1; then
  GIT_SHA="$(git -C "$ROOT_DIR" rev-parse --short HEAD)"
fi
BUILD_TIME="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date '+%Y-%m-%d %H:%M:%S')"

cat >"$STAGING/MANIFEST.txt" <<EOF
product=安全综合管理平台
edition=docker-standalone
version=${VERSION}
built_at=${BUILD_TIME}
git_commit=${GIT_SHA}
components=AICodeaudit,code-audit-report-system
install=./install.sh
default_mode=standalone
access=http://localhost:8081
vuln_ops=http://localhost:8081/vuln-ops/dashboard
EOF

cat >"$STAGING/INSTALL.md" <<EOF
# 安全综合管理平台 Docker 一键安装包 ${VERSION}

本包包含：

- **随影·代码审计系统**（AICodeaudit）
- **漏洞运营子系统**（code-audit-report-system）
- MySQL 8、Neo4j（Compose 自动拉起）

默认 **Standalone** 模式（不含 Dify，适合生产小/中内存服务器）。

## 前置条件

- Linux / macOS 宿主机
- Docker 20.10+ 与 \`docker compose\` v2
- 建议内存 ≥ 4GB（推荐 8GB+）
- 开放端口：默认 **8081**（可在 \`.env\` 中改 \`APP_PORT\`）

## 一键安装

\`\`\`bash
tar xzf ${PKG_NAME}.tar.gz
cd ${PKG_NAME}
chmod +x install.sh start.sh stop.sh status.sh
./install.sh
\`\`\`

脚本会自动：

1. 从 \`.env.example\` 生成 \`.env\`
2. 随机生成数据库密码、JWT、集成令牌、License 激活密钥、admin 初始密码
3. \`docker compose\` 构建并启动全部服务

## 访问

| 入口 | 地址 |
|------|------|
| 主系统 | http://localhost:8081 |
| 漏洞运营（嵌入） | http://localhost:8081/vuln-ops/dashboard |

首次登录账号一般为 \`admin\`，初始密码见 \`AICodeaudit/.env\` 中的 \`ADMIN_INITIAL_PASSWORD\`。

生产环境需在 **/license** 页上传 License（激活密钥见 \`.env\` 的 \`LICENSE_BOOTSTRAP_SECRET\`）。

## 日常运维

\`\`\`bash
./start.sh    # 启动
./stop.sh     # 停止
./status.sh   # 状态
\`\`\`

## 目录说明

\`\`\`
${PKG_NAME}/
├── install.sh / start.sh / stop.sh / status.sh
├── AICodeaudit/                 # 主系统 + Compose
│   ├── artifacts/               # 预构建 JAR / 前端
│   └── docker/                  # Release Dockerfile
└── code-audit-report-system/    # 漏洞运营预构建制品
    └── artifacts/
\`\`\`

## 可选：启用 Dify（完整 AI 能力）

需要额外内存（建议 16GB+）与 GitHub 网络。将 \`AICodeaudit/.env\` 中 \`COMPOSE_MODE\` 改为 \`full\` 后执行：

\`\`\`bash
cd AICodeaudit
./install.sh
\`\`\`
EOF

mkdir -p "$DIST_DIR"
ARCHIVE="$DIST_DIR/${PKG_NAME}.tar.gz"
rm -f "$ARCHIVE" "${ARCHIVE}.sha256"

info "压缩 ${ARCHIVE} ..."
tar -czf "$ARCHIVE" -C "$DIST_DIR" "$PKG_NAME"

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$ARCHIVE" | awk '{print $1}' >"${ARCHIVE}.sha256"
elif command -v shasum >/dev/null 2>&1; then
  shasum -a 256 "$ARCHIVE" | awk '{print $1}' >"${ARCHIVE}.sha256"
fi

SIZE="$(du -h "$ARCHIVE" | awk '{print $1}')"
info "完成: $ARCHIVE (${SIZE})"
info "      ${ARCHIVE}.sha256"
info ""
info "生产机一键安装:"
info "  tar xzf ${PKG_NAME}.tar.gz && cd ${PKG_NAME} && ./install.sh"
