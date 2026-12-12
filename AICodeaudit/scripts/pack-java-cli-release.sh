#!/usr/bin/env bash
# 打包「Java 扫描引擎 CLI」独立分发包（作为 GitHub Release 附件分发）：
#   Releases/dist/aicodeaudit-java-engine-cli-<version>.tar.gz （fat jar + README + 默认规则包模板）
#
# 与 pack-engine-dist.sh 的区别：engine-dist 面向平台「引擎安装命令」部署形态（HTTP worker），
# 本包面向最终用户独立使用（java -jar 即扫，无需部署平台）。
#
# 用法：
#   ./scripts/pack-java-cli-release.sh               # 构建 worker（需 JDK17+Maven）并打包
#   SKIP_BUILD=1 ./scripts/pack-java-cli-release.sh  # 复用 target/ 现有 jar（CI：engine-dist 已构建）
#   RELEASE_VERSION=2026.12 ...                      # 版本号；缺省 <日期>-<gitsha>
#   OBFUSCATE=0 ...                                  # 跳过 ProGuard 混淆（默认开启）
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
WORKER_DIR="$ROOT_DIR/java-analysis-worker"
DIST_DIR="$ROOT_DIR/Releases/dist"

VERSION="${RELEASE_VERSION:-$(date +%Y%m%d)-$(git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null || echo local)}"
SKIP_BUILD="${SKIP_BUILD:-0}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

command -v tar >/dev/null 2>&1 || { err "缺少 tar"; exit 1; }

mkdir -p "$DIST_DIR"

if [ "$SKIP_BUILD" != "1" ]; then
  command -v mvn >/dev/null 2>&1 || { err "缺少 mvn（构建 java-analysis-worker 需要 JDK17 + Maven）"; exit 1; }
  info "构建 java-analysis-worker（JDK17）..."
  (cd "$WORKER_DIR" && mvn -q -DskipTests package)
fi

JAR="$(ls "$WORKER_DIR"/target/java-analysis-worker-*.jar 2>/dev/null | grep -v sources | head -1 || true)"
if [ -z "$JAR" ]; then
  err "缺少 worker jar（先构建，或去掉 SKIP_BUILD）"
  exit 1
fi

# 混淆（默认开启；OBFUSCATE=0 跳过）。运行库 JAVA_HOME 取当前 JAVA_HOME（CI 为 JDK17）。
if [ "${OBFUSCATE:-1}" = "1" ]; then
  OBF_JAR="$WORKER_DIR/target/java-analysis-worker-obf.jar"
  info "混淆 worker jar（ProGuard）..."
  sh "$ROOT_DIR/scripts/obfuscate-jar.sh" "$JAR" "$OBF_JAR" "$ROOT_DIR/scripts/proguard/worker.pro" "${JAVA_HOME:?混淆需要 JAVA_HOME}"
  JAR="$OBF_JAR"
fi

STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT
# 对外产品名 java-scan-cli.jar；README 讲解 CLI 用法；默认规则包随包提供（可复制改作 --rulepack 模板）
cp "$JAR" "$STAGING/java-scan-cli.jar"
cp "$WORKER_DIR/README.md" "$STAGING/README.md"
cp "$WORKER_DIR/src/main/resources/cli-default-rulepack.json" "$STAGING/default-rulepack.json"

FILE="$DIST_DIR/aicodeaudit-java-engine-cli-${VERSION}.tar.gz"
tar -czf "$FILE" -C "$STAGING" .
if command -v sha256sum >/dev/null 2>&1; then
  SHA="$(sha256sum "$FILE" | awk '{print $1}')"
else
  SHA="$(shasum -a 256 "$FILE" | awk '{print $1}')"
fi
printf '%s  %s\n' "$SHA" "$(basename "$FILE")" > "$FILE.sha256"
size=$(wc -c < "$FILE" | tr -d ' ')
info "aicodeaudit-java-engine-cli-${VERSION}.tar.gz → $FILE (${size}B sha256=${SHA:0:12}…)"
