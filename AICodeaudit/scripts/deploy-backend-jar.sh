#!/usr/bin/env bash
# ============================================================================
# backend jar 热更部署（无代理环境的正式部署通道）
# ----------------------------------------------------------------------------
# 背景：docker compose build 走 BuildKit，需联网解析 docker.io 基础镜像元数据；
#       本机代理不可用时构建被阻断（proxyconnect connection refused）。
#       本脚本复用容器既有热更模式（/app/app.jar + app.jar.bak-*）：
#       本地 JDK8 打包 → 容器内备份 → 替换 → 重启 → 健康检查。
# 注意：容器重建（docker compose up -d --force-recreate / down+up）会使镜像内
#       旧 app.jar 复活——重建后需重新执行本脚本，或修复代理后正式构建镜像。
# 用法：scripts/deploy-backend-jar.sh [容器名，默认 aicodeaudit-backend-1]
# ============================================================================
set -euo pipefail

CONTAINER="${1:-aicodeaudit-backend-1}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
JAVA8_HOME="${JAVA8_HOME:-/Library/Java/JavaVirtualMachines/jdk-1.8.jdk/Contents/Home}"

echo "==> [1/5] 打包 backend（JDK8）"
(cd "$ROOT" && JAVA_HOME="$JAVA8_HOME" mvn -q -pl backend -am -DskipTests clean package)

# 版本随 CalVer 迭代（2026.10-SNAPSHOT...），动态探测产物而非硬编码 jar 名
JAR="$(ls -t "$ROOT"/backend/target/code-audit-backend-*.jar 2>/dev/null | head -1)"
if [ -z "$JAR" ]; then
  echo "!! 打包产物不存在：$ROOT/backend/target/code-audit-backend-*.jar" >&2
  exit 1
fi
echo "    产物：$(basename "$JAR")"

echo "==> [2/5] 备份容器内旧 jar"
STAMP="$(date +%Y%m%d%H%M%S)"
docker exec "$CONTAINER" sh -c "cp /app/app.jar /app/app.jar.bak-$STAMP 2>/dev/null || true"
docker exec "$CONTAINER" sh -c "ls -t /app/app.jar.bak-* 2>/dev/null | tail -n +6 | xargs -r rm -f"
echo "    备份为 /app/app.jar.bak-${STAMP}（保留最近 5 份）"

echo "==> [3/5] 替换 app.jar"
docker cp "$JAR" "$CONTAINER":/app/app.jar

echo "==> [4/5] 重启容器"
docker restart "$CONTAINER"

echo "==> [5/5] 等待健康检查（最长 120s）"
for i in $(seq 1 24); do
  sleep 5
  STATUS="$(docker ps --filter "name=$CONTAINER" --format '{{.Status}}' || true)"
  echo "    [$i] $STATUS"
  case "$STATUS" in
    *healthy*) echo "✅ 部署完成：$CONTAINER 已 healthy"; exit 0 ;;
  esac
done
echo "!! 120s 内未达 healthy，请检查 docker logs $CONTAINER" >&2
exit 1
