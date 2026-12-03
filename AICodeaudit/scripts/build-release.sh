#!/bin/sh
# 构建前后端并输出到 Releases/<version>/
#
# 后端经聚合 pom（AICodeaudit/pom.xml）构建：-pl backend -am 把 backend-common /
# backend-scan-orch 一并纳入 reactor，干净机器（CI runner）上无需预先 install 兄弟模块。
# 漏洞运营子系统（../code-audit-report-system，存在时）一并构建，供 standalone /
# full-stack 剖面的镜像使用（BUILD_VULN_OPS=0 可关闭）。
#
# 版本守卫：RELEASE_VERSION（git tag）的年月必须等于 pom 基线年月，防止月度基线未升位时
# 打出错误月份的版本（如 11 月分支仍停留在上月的基线，却打出上月的 tag）。SKIP_VERSION_GUARD=1 跳过。
set -eu

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

BACKEND_DIR="$ROOT_DIR/backend"
FRONTEND_DIR="$ROOT_DIR/frontend"
VULN_OPS_DIR="$ROOT_DIR/../code-audit-report-system"
RELEASES_DIR="$ROOT_DIR/Releases"

# 从 pom.xml 读取本项目 version（避免读到 parent 的 2.7.18）
read_pom_version() {
  awk '
    /<artifactId>code-audit-backend<\/artifactId>/ { found=1; next }
    found && /<version>/ {
      gsub(/.*<version>|<\/version>.*/, "")
      print
      exit
    }
  ' "$BACKEND_DIR/pom.xml"
}

# 取版本的年月（兼容 v 前缀、-SNAPSHOT 后缀、补丁号与 -rc.N）：v2026.11-rc.1 -> 2026.11
version_year_month() {
  printf '%s\n' "$1" | sed -nE 's/^v?([0-9]{4}\.[0-9]{2}).*/\1/p'
}

POM_VERSION="$(read_pom_version)"
[ -n "$POM_VERSION" ] || { echo "[ERR ] 无法解析 backend 版本号" >&2; exit 1; }

VERSION="${RELEASE_VERSION:-$POM_VERSION}"
if [ -z "$VERSION" ]; then
  echo "[ERR] 无法解析发布版本号" >&2
  exit 1
fi

if [ "${SKIP_VERSION_GUARD:-0}" != "1" ] && [ -n "${RELEASE_VERSION:-}" ]; then
  TAG_YM="$(version_year_month "$RELEASE_VERSION")"
  POM_YM="$(version_year_month "$POM_VERSION")"
  if [ -z "$TAG_YM" ] || [ "$TAG_YM" != "$POM_YM" ]; then
    echo "[ERR ] 版本守卫失败：RELEASE_VERSION=${RELEASE_VERSION} 与 pom 基线 ${POM_VERSION} 年月不一致" >&2
    echo "[ERR ] 请先统一版本基线（scripts/release-monthly.sh --bump-only），或设 SKIP_VERSION_GUARD=1 跳过" >&2
    exit 1
  fi
fi

BUILD_VULN_OPS="${BUILD_VULN_OPS:-auto}"
case "$BUILD_VULN_OPS" in
  0|1|auto) ;;
  *) echo "[ERR ] BUILD_VULN_OPS 仅支持 0 / 1 / auto" >&2; exit 1 ;;
esac
if [ "$BUILD_VULN_OPS" = "auto" ]; then
  if [ -f "$VULN_OPS_DIR/backend-java/pom.xml" ] && [ -d "$VULN_OPS_DIR/frontend" ]; then
    BUILD_VULN_OPS=1
  else
    BUILD_VULN_OPS=0
  fi
fi

OUT_DIR="$RELEASES_DIR/$VERSION"
BACKEND_OUT="$OUT_DIR/backend"
FRONTEND_OUT="$OUT_DIR/frontend"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

# 后端须在 JDK 8 下构建；优先 jenv（与仓库 .java-version 一致）
mvn_cmd() {
  if command -v jenv >/dev/null 2>&1; then
    jenv exec mvn "$@"
  else
    mvn "$@"
  fi
}

info "AICodeaudit 发布打包 -> Releases/${VERSION}（pom 基线 ${POM_VERSION}）"

if ! command -v mvn >/dev/null 2>&1; then
  err "需要 Maven (mvn)"
  exit 1
fi
if ! command -v npm >/dev/null 2>&1; then
  err "需要 npm"
  exit 1
fi

info "构建后端 (聚合 pom: -pl backend -am package -DskipTests) ..."
(cd "$ROOT_DIR" && mvn_cmd -q -pl backend -am package -DskipTests -Dmaven.test.skip=true -Dmaven.javadoc.skip=true)

JAR_SRC="$BACKEND_DIR/target/code-audit-backend-${POM_VERSION}.jar"
if [ ! -f "$JAR_SRC" ]; then
  JAR_SRC="$(ls "$BACKEND_DIR"/target/code-audit-backend-*.jar 2>/dev/null | grep -v '\.original$' | head -n1 || true)"
fi
if [ -z "$JAR_SRC" ] || [ ! -f "$JAR_SRC" ]; then
  err "未找到 backend target JAR"
  exit 1
fi

info "构建前端 (npm ci && npm run build) ..."
(cd "$FRONTEND_DIR" && npm ci && npm run build)

if [ ! -d "$FRONTEND_DIR/dist" ]; then
  err "未找到 frontend/dist"
  exit 1
fi

VULN_JAR_SRC=""
if [ "$BUILD_VULN_OPS" -eq 1 ]; then
  info "构建漏洞运营后端 (mvn package -DskipTests) ..."
  (cd "$VULN_OPS_DIR/backend-java" && mvn_cmd -q package -DskipTests -Dmaven.test.skip=true -Dmaven.javadoc.skip=true)
  VULN_JAR_SRC="$VULN_OPS_DIR/backend-java/target/vulnerability-management-platform.jar"
  if [ ! -f "$VULN_JAR_SRC" ]; then
    VULN_JAR_SRC="$(ls "$VULN_OPS_DIR"/backend-java/target/*.jar 2>/dev/null | grep -v '\.original$' | grep -v sources | head -n1 || true)"
  fi
  if [ -z "$VULN_JAR_SRC" ] || [ ! -f "$VULN_JAR_SRC" ]; then
    err "未找到漏洞运营 backend JAR"
    exit 1
  fi

  info "构建漏洞运营前端 (npm ci && npm run build) ..."
  (cd "$VULN_OPS_DIR/frontend" && npm ci && npm run build)
  if [ ! -f "$VULN_OPS_DIR/frontend/dist/index.html" ]; then
    err "未找到漏洞运营 frontend/dist"
    exit 1
  fi
fi

info "写入 Releases/${VERSION} ..."
rm -rf "$OUT_DIR"
mkdir -p "$BACKEND_OUT" "$FRONTEND_OUT"

cp "$JAR_SRC" "$BACKEND_OUT/code-audit-backend.jar"

# 静态资源：dist 内容放入 frontend/
# shellcheck disable=SC2086
cp -R "$FRONTEND_DIR/dist/"* "$FRONTEND_OUT/"

if [ "$BUILD_VULN_OPS" -eq 1 ]; then
  mkdir -p "$OUT_DIR/vuln-ops-backend" "$OUT_DIR/vuln-ops-frontend"
  cp "$VULN_JAR_SRC" "$OUT_DIR/vuln-ops-backend/vuln-ops-backend.jar"
  # shellcheck disable=SC2086
  cp -R "$VULN_OPS_DIR/frontend/dist/"* "$OUT_DIR/vuln-ops-frontend/"
fi

GIT_SHA="unknown"
if command -v git >/dev/null 2>&1 && git -C "$ROOT_DIR" rev-parse --short HEAD >/dev/null 2>&1; then
  GIT_SHA="$(git -C "$ROOT_DIR" rev-parse --short HEAD)"
fi

BUILD_TIME="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date '+%Y-%m-%d %H:%M:%S')"

cat >"$OUT_DIR/MANIFEST.txt" <<EOF
product=AICodeaudit
version=${VERSION}
pom_version=${POM_VERSION}
built_at=${BUILD_TIME}
git_commit=${GIT_SHA}
backend_jar=backend/code-audit-backend.jar
frontend_dir=frontend/
EOF
if [ "$BUILD_VULN_OPS" -eq 1 ]; then
  cat >>"$OUT_DIR/MANIFEST.txt" <<EOF
vuln_ops_jar=vuln-ops-backend/vuln-ops-backend.jar
vuln_ops_frontend_dir=vuln-ops-frontend/
EOF
fi

cat >"$BACKEND_OUT/RUN.md" <<'EOF'
# 后端运行说明

## 前置

- JDK 8+
- MySQL、Neo4j 已安装并配置（见仓库 `docs/install-native.md`）

## 启动

```bash
export MYSQL_PASSWORD='你的MySQL密码'
export NEO4J_PASSWORD='你的Neo4j密码'
# 可选
export JWT_SECRET='至少32字符的密钥'

java -jar code-audit-backend.jar
```

默认端口 **8082**。生产环境请配置 `application.properties` 外部覆盖或环境变量，并启用 License。

## 与前端联调

将 Web 服务器根目录指向前端发布包中的 `../frontend/`，并将 `/api` 反向代理到 `http://127.0.0.1:8082`。
EOF

# 更新 latest 指针（文本文件，避免符号链接在 Windows 上的问题）
echo "$VERSION" >"$RELEASES_DIR/latest.txt"

info "完成"
info "  后端: $BACKEND_OUT/code-audit-backend.jar"
info "  前端: $FRONTEND_OUT/"
if [ "$BUILD_VULN_OPS" -eq 1 ]; then
  info "  漏洞运营: $OUT_DIR/vuln-ops-backend/vuln-ops-backend.jar, $OUT_DIR/vuln-ops-frontend/"
fi
info "  清单: $OUT_DIR/MANIFEST.txt"
info "  当前版本标记: Releases/latest.txt -> ${VERSION}"
