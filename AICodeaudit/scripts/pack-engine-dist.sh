#!/usr/bin/env bash
# 按引擎打包「安装命令」分发制品到 engine-dist/（Server 端 engine.install.dist-dir 指向的目录）。
#
# 产物:
#   engine-dist/<ENGINE_CODE>-<version>.tar.gz        （含 run.sh + engine-manifest.json + 引擎产物）
#   engine-dist/index.json                            （引擎 → 版本/文件/sha256/尺寸，后端读取展示与校验）
#
# 包结构（解压到安装目录后）:
#   run.sh                 启动脚本（source ./env.sh 后按引擎启动；env.sh 由 bootstrap 生成）
#   engine-manifest.json   engineCode/version/backendVersion/platform/runtimeCheck
#   <引擎产物>             jar / 二进制 / 源码目录
#
# 用法:
#   ./scripts/pack-engine-dist.sh                    # 打包本机具备产物的全部引擎
#   ./scripts/pack-engine-dist.sh PYTHON_SAST AI_MEM # 只打指定引擎
#   SKIP_BUILD=1 ...                                 # 跳过 mvn/go/dotnet/composer/npm 构建，仅用现有产物
#   STRICT=1 ...                                     # 任一引擎缺产物或工具链即失败（CI 发布用；缺省跳过并告警）
#   DIST_DIR=/app/engine-dist ...                    # 输出目录覆盖
#
# 环境变量:
#   ENGINE_DIST_VERSION  包版本；缺省 <日期>-<gitsha>。发布时传 git tag 对应版本（后端与引擎同版本号）
#   BACKEND_VERSION      写入清单的配套后端版本；缺省取 RELEASE_VERSION，再缺省取包版本
#   GOOS / GOARCH        GO_DEEP 交叉编译目标；缺省 linux / amd64（目标多为 Linux 容器，与构建机架构无关）
#   GO_DEEP_BIN          SKIP_BUILD=1 时已编译好的 GO_DEEP 二进制路径
#   CSHARP_PUBLISH_DIR   SKIP_BUILD=1 时 dotnet publish 输出目录（不再从 publish*/ 通配猜测）
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DIST_DIR="${DIST_DIR:-$ROOT_DIR/engine-dist}"
SKIP_BUILD="${SKIP_BUILD:-0}"
STRICT="${STRICT:-0}"
GOOS="${GOOS:-linux}"
GOARCH="${GOARCH:-amd64}"
PLATFORM="${PLATFORM:-${GOOS}-${GOARCH}}"

VERSION="${ENGINE_DIST_VERSION:-$(date +%Y%m%d)-$(git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null || echo local)}"
BACKEND_VERSION="${BACKEND_VERSION:-${RELEASE_VERSION:-$VERSION}}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

ALL_ENGINES="JAVA_DEEP GO_DEEP PHP_SAST NODE_SAST CSHARP_SAST PYTHON_SAST CPP_SAST AI_MEM"
ENGINES="${*:-$ALL_ENGINES}"

command -v tar >/dev/null 2>&1 || { err "缺少 tar"; exit 1; }
command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || { err "缺少 sha256 工具"; exit 1; }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

# 依赖缺失：STRICT 模式中止发布，否则返回 1（调用方按「产物缺失」跳过该引擎）
strict_fail() {
  local engine="$1" reason="$2"
  if [ "$STRICT" = "1" ]; then
    err "${engine}：${reason}（STRICT=1，中止）"
    exit 1
  fi
  return 1
}

require_tool() {
  local engine="$1" tool="$2"
  command -v "$tool" >/dev/null 2>&1 && return 0
  strict_fail "$engine" "缺少工具 ${tool}"
}

# 引擎产物缺失：STRICT 模式失败，否则跳过
engine_unavailable() {
  local engine="$1"
  if [ "$STRICT" = "1" ]; then
    err "${engine}：产物缺失或工具链不可用（STRICT=1，中止）"
    exit 1
  fi
  warn "${engine} 产物缺失或工具链不可用，跳过（可用 SKIP_BUILD=0 触发构建，或先手动构建；CI 发布请用 STRICT=1）"
  SKIPPED=$((SKIPPED + 1))
}

write_manifest() {
  local dir="$1" engine="$2" runtime_check="$3"
  cat > "$dir/engine-manifest.json" <<EOF
{
  "engineCode": "$engine",
  "version": "$VERSION",
  "backendVersion": "$BACKEND_VERSION",
  "platform": "$PLATFORM",
  "runtimeCheck": "$runtime_check",
  "startCmd": "bash run.sh"
}
EOF
}

# run.sh 由 bootstrap 生成的 env.sh 提供全部环境变量（AIC_ENGINE_PORT/心跳/worker token）
write_run_sh() {
  local dir="$1" engine="$2"
  cat > "$dir/run.sh" <<'EOF'
#!/usr/bin/env bash
# AICodeaudit 引擎启动脚本（安装命令部署形态）。env.sh 由 bootstrap 写入同目录。
set -eu
cd "$(dirname "$0")"
[ -f ./env.sh ] && . ./env.sh
PORT="${AIC_ENGINE_PORT:-18090}"
EOF
  case "$engine" in
    JAVA_DEEP|AI_MEM)
      cat >> "$dir/run.sh" <<'EOF'
JAR="$(ls ./*.jar 2>/dev/null | head -1)"
[ -n "$JAR" ] || { echo "[run.sh] 缺少引擎 jar" >&2; exit 1; }
exec java ${JAVA_OPTS:-} -jar "$JAR"
EOF
      ;;
    GO_DEEP)
      cat >> "$dir/run.sh" <<'EOF'
exec ./go-analysis-worker
EOF
      ;;
    PHP_SAST)
      cat >> "$dir/run.sh" <<'EOF'
php bin/heartbeat.php &
HB_PID=$!
term() { kill -TERM "$HB_PID" 2>/dev/null || true; wait "$HB_PID" 2>/dev/null || true; exit 0; }
trap term TERM INT
php -S "0.0.0.0:$PORT" bin/php-server &
SERVER_PID=$!
wait "$SERVER_PID"
EOF
      ;;
    NODE_SAST)
      cat >> "$dir/run.sh" <<'EOF'
if [ ! -d node_modules ]; then
  echo "[run.sh] node_modules 缺失，执行 npm install --omit=dev ..."
  npm install --omit=dev --no-audit --no-fund
fi
exec node bin/node-analyze --serve --port "$PORT"
EOF
      ;;
    CSHARP_SAST)
      cat >> "$dir/run.sh" <<'EOF'
exec dotnet CsharpAnalysisWorker.dll
EOF
      ;;
    PYTHON_SAST)
      cat >> "$dir/run.sh" <<'EOF'
exec python3 bin/python-analyze --serve --port "$PORT"
EOF
      ;;
    CPP_SAST)
      cat >> "$dir/run.sh" <<'EOF'
if ! python3 -c "import tree_sitter, tree_sitter_c, tree_sitter_cpp" 2>/dev/null; then
  echo "[run.sh] tree-sitter 依赖缺失，执行 pip install -r requirements.txt ..."
  pip3 install -r requirements.txt
fi
exec python3 bin/cpp-analyze --serve --port "$PORT"
EOF
      ;;
  esac
  chmod +x "$dir/run.sh"
}

build_engine() {
  local engine="$1" staging="$2"
  case "$engine" in
    JAVA_DEEP)
      if [ "$SKIP_BUILD" != "1" ]; then
        require_tool "$engine" mvn || return 1
        info "构建 java-analysis-worker ..."
        (cd "$ROOT_DIR/java-analysis-worker" && mvn -q -DskipTests package) \
          || strict_fail "$engine" "mvn package 失败" || return 1
      fi
      local jar
      jar="$(ls "$ROOT_DIR"/java-analysis-worker/target/java-analysis-worker-*.jar 2>/dev/null | grep -v sources | head -1 || true)"
      if [ -n "$jar" ] && [ "${OBFUSCATE:-1}" = "1" ]; then
        # Java 引擎为对外分发的核心 IP：默认 ProGuard 混淆（OBFUSCATE=0 逃生口）
        local obf_jar="$ROOT_DIR/java-analysis-worker/target/java-analysis-worker-obf.jar"
        info "混淆 java-analysis-worker（ProGuard；OBFUSCATE=0 可跳过）..."
        sh "$ROOT_DIR/scripts/obfuscate-jar.sh" "$jar" "$obf_jar" \
          "$ROOT_DIR/scripts/proguard/worker.pro" "${JAVA_HOME:?}" \
          || strict_fail "$engine" "混淆失败" || return 1
        jar="$obf_jar"
      fi
      [ -n "$jar" ] && cp "$jar" "$staging/" && return 0
      return 1 ;;
    AI_MEM)
      local jar
      if [ "$SKIP_BUILD" != "1" ]; then
        require_tool "$engine" mvn || return 1
        info "构建 ai-audit-worker ..."
        (cd "$ROOT_DIR/ai-audit-worker" && mvn -q -DskipTests package) \
          || strict_fail "$engine" "mvn package 失败" || return 1
      fi
      jar="$(ls "$ROOT_DIR"/ai-audit-worker/target/ai-audit-worker-*.jar 2>/dev/null | grep -v sources | head -1 || true)"
      [ -n "$jar" ] && cp "$jar" "$staging/" && return 0
      return 1 ;;
    GO_DEEP)
      local bin="$staging/go-analysis-worker"
      if [ "$SKIP_BUILD" = "1" ]; then
        [ -n "${GO_DEEP_BIN:-}" ] && [ -f "$GO_DEEP_BIN" ] && cp "$GO_DEEP_BIN" "$bin" && return 0
        return 1
      fi
      require_tool "$engine" go || return 1
      # 交叉编译：目标平台由 GOOS/GOARCH 指定（缺省 linux/amd64），不随构建机架构
      info "构建 go-analysis-worker（CGO_ENABLED=0 GOOS=$GOOS GOARCH=${GOARCH}）..."
      (cd "$ROOT_DIR/go-analysis-worker" && CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -o "$bin" ./cmd/worker) \
        || strict_fail "$engine" "go build 失败" || return 1
      return 0 ;;
    PHP_SAST)
      [ -d "$ROOT_DIR/php-analysis-worker/src" ] || return 1
      # bin/php-server 启动即 require vendor/autoload.php，而 vendor/ 不入库：缺则按 composer.lock 安装
      if [ ! -f "$ROOT_DIR/php-analysis-worker/vendor/autoload.php" ]; then
        if [ "$SKIP_BUILD" = "1" ]; then
          strict_fail "$engine" "缺少 vendor/（SKIP_BUILD=1 不安装依赖）" || return 1
        fi
        require_tool "$engine" composer || return 1
        info "安装 PHP 依赖（composer install --no-dev）..."
        (cd "$ROOT_DIR/php-analysis-worker" && composer install --no-dev --no-interaction --no-progress --optimize-autoloader) \
          || strict_fail "$engine" "composer install 失败" || return 1
      fi
      # 复制用 && 链：本函数在条件上下文中调用（set -e 不生效），任何一步失败都必须返回 1
      cp -R "$ROOT_DIR/php-analysis-worker/src" "$staging/src" \
        && cp -R "$ROOT_DIR/php-analysis-worker/bin" "$staging/bin" \
        && cp -R "$ROOT_DIR/php-analysis-worker/vendor" "$staging/vendor" \
        || return 1
      rm -rf "$staging/bin/__pycache__" 2>/dev/null || true
      return 0 ;;
    NODE_SAST)
      [ -d "$ROOT_DIR/node-analysis-worker/src" ] || return 1
      cp -R "$ROOT_DIR/node-analysis-worker/src" "$staging/src" \
        && cp -R "$ROOT_DIR/node-analysis-worker/bin" "$staging/bin" \
        && cp "$ROOT_DIR/node-analysis-worker/package.json" "$staging/" \
        || return 1
      cp -R "$ROOT_DIR/node-analysis-worker/rules" "$staging/rules" 2>/dev/null || true
      cp "$ROOT_DIR/node-analysis-worker/package-lock.json" "$staging/" 2>/dev/null || true
      # 发布包必须离线可启动：node_modules 随包分发（缺则在打包机安装；CI 的 SKIP_BUILD=0 路径）
      local nm="$ROOT_DIR/node-analysis-worker/node_modules"
      if [ ! -d "$nm" ] && [ "$SKIP_BUILD" != "1" ]; then
        require_tool "$engine" npm || return 1
        info "安装 Node 依赖（npm ci --omit=dev）..."
        (cd "$ROOT_DIR/node-analysis-worker" && { npm ci --omit=dev --no-audit --no-fund || npm install --omit=dev --no-audit --no-fund; }) \
          || strict_fail "$engine" "npm install 失败" || return 1
      fi
      if [ -d "$nm" ]; then
        info "包含 node_modules（离线可启动；体积较大）"
        cp -R "$nm" "$staging/node_modules"
        return 0
      fi
      if [ "$STRICT" = "1" ]; then
        err "${engine}：缺少 node_modules，发布包必须离线可启动（STRICT=1，中止）"
        exit 1
      fi
      warn "NODE_SAST 未包含 node_modules，run.sh 将在目标机执行 npm install（需外网）"
      return 0 ;;
    CSHARP_SAST)
      if [ "$SKIP_BUILD" = "1" ]; then
        # 不再从 publish*/ 通配猜测：历史目录可能是其他架构的产物（如 macOS arm64 的 apphost）
        if [ -n "${CSHARP_PUBLISH_DIR:-}" ] && [ -f "$CSHARP_PUBLISH_DIR/CsharpAnalysisWorker.dll" ]; then
          cp -R "$CSHARP_PUBLISH_DIR/." "$staging/"
          return 0
        fi
        strict_fail "$engine" "SKIP_BUILD=1 需要 CSHARP_PUBLISH_DIR 指向 dotnet publish 输出目录" || return 1
      fi
      require_tool "$engine" dotnet || return 1
      info "构建 csharp-analysis-worker（dotnet publish）..."
      # UseAppHost=false：不生成构建机架构的原生启动程序；包内由 run.sh 以 dotnet <dll> 启动，产物跨架构通用
      (cd "$ROOT_DIR/csharp-analysis-worker" && dotnet publish -c Release -p:UseAppHost=false -o "$staging") \
        || strict_fail "$engine" "dotnet publish 失败" || return 1
      return 0 ;;
    PYTHON_SAST)
      [ -d "$ROOT_DIR/python-analysis-worker/src" ] || return 1
      cp -R "$ROOT_DIR/python-analysis-worker/src" "$staging/src" \
        && cp -R "$ROOT_DIR/python-analysis-worker/bin" "$staging/bin" \
        || return 1
      find "$staging" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
      return 0 ;;
    CPP_SAST)
      [ -d "$ROOT_DIR/cpp-analysis-worker/src" ] || return 1
      cp -R "$ROOT_DIR/cpp-analysis-worker/src" "$staging/src" \
        && cp -R "$ROOT_DIR/cpp-analysis-worker/bin" "$staging/bin" \
        && cp "$ROOT_DIR/cpp-analysis-worker/requirements.txt" "$staging/requirements.txt" \
        || return 1
      find "$staging" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
      return 0 ;;
    *)
      err "未知引擎：${engine}（可选：${ALL_ENGINES}）"; exit 2 ;;
  esac
}

# 与后端 EngineInstallSupport.specs() 的 runtimeCheck 保持一致（bootstrap 下发给安装命令做运行时预检）
runtime_check_of() {
  case "$1" in
    JAVA_DEEP|AI_MEM) echo "java -version" ;;
    GO_DEEP) echo "true" ;;
    PHP_SAST) echo "php -v" ;;
    NODE_SAST) echo "node -v" ;;
    CSHARP_SAST) echo "dotnet --info" ;;
    PYTHON_SAST|CPP_SAST) echo "python3 --version" ;;
    *) echo "true" ;;
  esac
}

# ── 主流程 ────────────────────────────────────────────────────────
mkdir -p "$DIST_DIR"
STAGING_ROOT="$(mktemp -d)"
trap 'rm -rf "$STAGING_ROOT"' EXIT

PACKAGED=0
SKIPPED=0
PACKAGES_JSONL="$STAGING_ROOT/packages.jsonl"
: > "$PACKAGES_JSONL"
for engine in $ENGINES; do
  engine="$(echo "$engine" | tr '[:lower:]' '[:upper:]')"
  info "打包 $engine (version=$VERSION backend=$BACKEND_VERSION platform=$PLATFORM) ..."
  staging="$STAGING_ROOT/$engine"
  mkdir -p "$staging"
  if ! build_engine "$engine" "$staging"; then
    engine_unavailable "$engine"
    continue
  fi
  write_manifest "$staging" "$engine" "$(runtime_check_of "$engine")"
  write_run_sh "$staging" "$engine"

  file="$DIST_DIR/$engine-$VERSION.tar.gz"
  tar -czf "$file" -C "$staging" .
  size=$(wc -c < "$file" | tr -d ' ')
  sha=$(sha256_of "$file")
  info "$engine → $file (${size}B sha256=${sha:0:12}…)"
  printf '{"engineCode": "%s", "version": "%s", "backendVersion": "%s", "platform": "%s", "file": "%s", "sha256": "%s", "sizeBytes": %s}\n' \
    "$engine" "$VERSION" "$BACKEND_VERSION" "$PLATFORM" "$(basename "$file")" "$sha" "$size" >> "$PACKAGES_JSONL"
  PACKAGED=$((PACKAGED + 1))
done

if [ "$PACKAGED" -eq 0 ]; then
  err "没有产出任何引擎包"
  exit 1
fi
if [ "$SKIPPED" -gt 0 ]; then
  warn "${SKIPPED} 个引擎被跳过；index.json 中保留了它们此前的条目"
fi

# 合并 index.json：保留既有引擎（本次未打包的）条目
INDEX="$DIST_DIR/index.json"
python3 - "$INDEX" "$PACKAGES_JSONL" <<'EOF'
import datetime, json, os, sys
index_path, jsonl_path = sys.argv[1], sys.argv[2]
with open(jsonl_path) as f:
    new = [json.loads(line) for line in f if line.strip()]
old = {}
if os.path.exists(index_path):
    try:
        with open(index_path) as f:
            old = {p["engineCode"]: p for p in json.load(f).get("packages", [])}
    except Exception:
        old = {}
for p in new:
    old[p["engineCode"]] = p
doc = {"generatedAt": datetime.datetime.now().isoformat(timespec="seconds"),
       "packages": list(old.values())}
with open(index_path, "w") as f:
    json.dump(doc, f, ensure_ascii=False, indent=2)
print(f"[INFO] index.json 更新：{len(old)} 个引擎")
EOF

info "完成：$PACKAGED 个引擎包输出到 ${DIST_DIR}（后端 engine.install.dist-dir 指向该目录；配套后端版本 ${BACKEND_VERSION}）"
