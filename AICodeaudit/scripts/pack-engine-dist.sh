#!/usr/bin/env bash
# 按引擎打包「安装命令」分发制品到 engine-dist/（Server 端 engine.install.dist-dir 指向的目录）。
#
# 产物:
#   engine-dist/<ENGINE_CODE>-<version>.tar.gz        （含 run.sh + engine-manifest.json + 引擎产物）
#   engine-dist/index.json                            （引擎 → 版本/文件/sha256/尺寸，后端读取展示与校验）
#
# 包结构（解压到安装目录后）:
#   run.sh                 启动脚本（source ./env.sh 后按引擎启动；env.sh 由 bootstrap 生成）
#   engine-manifest.json   engineCode/version/runtimeCheck
#   <引擎产物>             jar / 二进制 / 源码目录
#
# 用法:
#   ./scripts/pack-engine-dist.sh                    # 打包本机具备产物的全部引擎
#   ./scripts/pack-engine-dist.sh PYTHON_SAST AI_MEM # 只打指定引擎
#   SKIP_BUILD=1 ...                                 # 跳过 mvn/go/dotnet 构建，仅用现有产物
#   DIST_DIR=/app/engine-dist ...                    # 输出目录覆盖
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DIST_DIR="${DIST_DIR:-$ROOT_DIR/engine-dist}"
SKIP_BUILD="${SKIP_BUILD:-0}"

VERSION="${ENGINE_DIST_VERSION:-$(date +%Y%m%d)-$(git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null || echo local)}"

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

write_manifest() {
  local dir="$1" engine="$2" runtime_check="$3"
  cat > "$dir/engine-manifest.json" <<EOF
{
  "engineCode": "$engine",
  "version": "$VERSION",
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
      local jar="$ROOT_DIR/java-analysis-worker/target/java-analysis-worker-0.1.0-SNAPSHOT.jar"
      if [ ! -f "$jar" ] && [ "$SKIP_BUILD" != "1" ] && command -v mvn >/dev/null 2>&1; then
        info "构建 java-analysis-worker ..."
        (cd "$ROOT_DIR/java-analysis-worker" && mvn -q -DskipTests package) || true
      fi
      jar="$(ls "$ROOT_DIR"/java-analysis-worker/target/java-analysis-worker-*.jar 2>/dev/null | grep -v sources | head -1 || true)"
      [ -n "$jar" ] && cp "$jar" "$staging/" && return 0
      return 1 ;;
    AI_MEM)
      local jar
      if [ "$SKIP_BUILD" != "1" ] && command -v mvn >/dev/null 2>&1; then
        info "构建 ai-audit-worker ..."
        (cd "$ROOT_DIR/ai-audit-worker" && mvn -q -DskipTests package) || true
      fi
      jar="$(ls "$ROOT_DIR"/ai-audit-worker/target/ai-audit-worker-*.jar 2>/dev/null | grep -v sources | head -1 || true)"
      [ -n "$jar" ] && cp "$jar" "$staging/" && return 0
      return 1 ;;
    GO_DEEP)
      local bin="$staging/go-analysis-worker"
      if [ "$SKIP_BUILD" != "1" ] && command -v go >/dev/null 2>&1; then
        info "构建 go-analysis-worker ..."
        (cd "$ROOT_DIR/go-analysis-worker" && CGO_ENABLED=0 go build -o "$bin" ./cmd/worker) && return 0
      fi
      return 1 ;;
    PHP_SAST)
      [ -d "$ROOT_DIR/php-analysis-worker/src" ] || return 1
      cp -R "$ROOT_DIR/php-analysis-worker/src" "$staging/src"
      cp -R "$ROOT_DIR/php-analysis-worker/bin" "$staging/bin"
      rm -rf "$staging/bin/__pycache__" 2>/dev/null || true
      return 0 ;;
    NODE_SAST)
      [ -d "$ROOT_DIR/node-analysis-worker/src" ] || return 1
      cp -R "$ROOT_DIR/node-analysis-worker/src" "$staging/src"
      cp -R "$ROOT_DIR/node-analysis-worker/bin" "$staging/bin"
      cp -R "$ROOT_DIR/node-analysis-worker/rules" "$staging/rules" 2>/dev/null || true
      cp "$ROOT_DIR/node-analysis-worker/package.json" "$staging/"
      cp "$ROOT_DIR/node-analysis-worker/package-lock.json" "$staging/" 2>/dev/null || true
      # node_modules 存在则随包分发（目标容器可能无外网）；否则 run.sh 现场 npm install
      if [ -d "$ROOT_DIR/node-analysis-worker/node_modules" ]; then
        info "包含 node_modules（离线可启动；体积较大）"
        cp -R "$ROOT_DIR/node-analysis-worker/node_modules" "$staging/node_modules"
      fi
      return 0 ;;
    CSHARP_SAST)
      local publish_dir
      publish_dir="$(ls -d "$ROOT_DIR"/csharp-analysis-worker/publish*/ 2>/dev/null | head -1 || true)"
      if [ -z "$publish_dir" ] && [ "$SKIP_BUILD" != "1" ] && command -v dotnet >/dev/null 2>&1; then
        info "构建 csharp-analysis-worker（dotnet publish）..."
        (cd "$ROOT_DIR/csharp-analysis-worker" && dotnet publish -c Release -o "$staging") && return 0
        return 1
      fi
      [ -n "$publish_dir" ] && cp -R "$publish_dir/." "$staging/" && return 0
      return 1 ;;
    PYTHON_SAST)
      [ -d "$ROOT_DIR/python-analysis-worker/src" ] || return 1
      cp -R "$ROOT_DIR/python-analysis-worker/src" "$staging/src"
      cp -R "$ROOT_DIR/python-analysis-worker/bin" "$staging/bin"
      find "$staging" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
      return 0 ;;
    CPP_SAST)
      [ -d "$ROOT_DIR/cpp-analysis-worker/src" ] || return 1
      cp -R "$ROOT_DIR/cpp-analysis-worker/src" "$staging/src"
      cp -R "$ROOT_DIR/cpp-analysis-worker/bin" "$staging/bin"
      cp "$ROOT_DIR/cpp-analysis-worker/requirements.txt" "$staging/requirements.txt"
      find "$staging" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
      return 0 ;;
    *)
      err "未知引擎：$engine（可选：$ALL_ENGINES）"; exit 2 ;;
  esac
}

runtime_check_of() {
  case "$1" in
    JAVA_DEEP|AI_MEM) echo "java -version" ;;
    GO_DEEP) echo "true" ;;
    PHP_SAST) echo "php -v" ;;
    NODE_SAST) echo "node -v" ;;
    CSHARP_SAST) echo "dotnet --info" ;;
    PYTHON_SAST) echo "python3 --version" ;;
  esac
}

# ── 主流程 ────────────────────────────────────────────────────────
mkdir -p "$DIST_DIR"
STAGING_ROOT="$(mktemp -d)"
trap 'rm -rf "$STAGING_ROOT"' EXIT

PACKAGED=0
PACKAGES_JSON_FILE="$STAGING_ROOT/packages.jsonl"
: > "$PACKAGES_JSON_FILE"
for engine in $ENGINES; do
  engine="$(echo "$engine" | tr '[:lower:]' '[:upper:]')"
  info "打包 $engine (version=$VERSION) ..."
  staging="$STAGING_ROOT/$engine"
  mkdir -p "$staging"
  if ! build_engine "$engine" "$staging"; then
    warn "$engine 产物缺失或工具链不可用，跳过（可用 SKIP_BUILD=0 触发构建，或先手动构建）"
    continue
  fi
  write_manifest "$staging" "$engine" "$(runtime_check_of "$engine")"
  write_run_sh "$staging" "$engine"

  file="$DIST_DIR/$engine-$VERSION.tar.gz"
  tar -czf "$file" -C "$staging" .
  size=$(wc -c < "$file" | tr -d ' ')
  sha=$(sha256_of "$file")
  info "$engine → $file (${size}B sha256=${sha:0:12}…)"
  printf '{"engineCode": "%s", "version": "%s", "file": "%s", "sha256": "%s", "sizeBytes": %s}\n' \
    "$engine" "$VERSION" "$(basename "$file")" "$sha" "$size" >> "$PACKAGES_JSON_FILE"
  PACKAGED=$((PACKAGED + 1))
done

if [ "$PACKAGED" -eq 0 ]; then
  err "没有产出任何引擎包"
  exit 1
fi

# 合并 index.json：保留既有引擎（本次未打包的）条目
INDEX="$DIST_DIR/index.json"
python3 - "$INDEX" "$PACKAGES_JSON_FILE" <<'EOF'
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

info "完成：$PACKAGED 个引擎包输出到 ${DIST_DIR}（后端 engine.install.dist-dir 指向该目录）"
