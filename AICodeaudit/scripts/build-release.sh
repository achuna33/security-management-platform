#!/bin/sh
# 构建前后端并输出到 Releases/<version>/
set -eu

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

BACKEND_DIR="$ROOT_DIR/backend"
FRONTEND_DIR="$ROOT_DIR/frontend"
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

VERSION="${RELEASE_VERSION:-$(read_pom_version)}"
if [ -z "$VERSION" ]; then
  echo "[ERR] 无法解析 backend 版本号" >&2
  exit 1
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

info "AICodeaudit 发布打包 -> Releases/${VERSION}"

if ! command -v mvn >/dev/null 2>&1; then
  err "需要 Maven (mvn)"
  exit 1
fi
if ! command -v npm >/dev/null 2>&1; then
  err "需要 npm"
  exit 1
fi

info "构建后端 (mvn package -DskipTests) ..."
(cd "$BACKEND_DIR" && mvn_cmd -q package -DskipTests -Dmaven.test.skip=true)

JAR_SRC="$BACKEND_DIR/target/code-audit-backend-${VERSION}.jar"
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

info "写入 Releases/${VERSION} ..."
rm -rf "$OUT_DIR"
mkdir -p "$BACKEND_OUT" "$FRONTEND_OUT"

cp "$JAR_SRC" "$BACKEND_OUT/code-audit-backend.jar"

# 静态资源：dist 内容放入 frontend/
# shellcheck disable=SC2086
cp -R "$FRONTEND_DIR/dist/"* "$FRONTEND_OUT/"

GIT_SHA="unknown"
if command -v git >/dev/null 2>&1 && git -C "$ROOT_DIR" rev-parse --short HEAD >/dev/null 2>&1; then
  GIT_SHA="$(git -C "$ROOT_DIR" rev-parse --short HEAD)"
fi

BUILD_TIME="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date '+%Y-%m-%d %H:%M:%S')"

cat >"$OUT_DIR/MANIFEST.txt" <<EOF
product=AICodeaudit
version=${VERSION}
built_at=${BUILD_TIME}
git_commit=${GIT_SHA}
backend_jar=backend/code-audit-backend.jar
frontend_dir=frontend/
EOF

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
export DIFY_API_URL='http://127.0.0.1:5001/v1/chat-messages'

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
info "  清单: $OUT_DIR/MANIFEST.txt"
info "  当前版本标记: Releases/latest.txt -> ${VERSION}"
