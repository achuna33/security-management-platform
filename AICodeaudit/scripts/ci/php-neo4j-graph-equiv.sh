#!/usr/bin/env bash
#
# M-R1 / TODO-035：PHP 调用图全量 vs 增量规范化 diff。
#
# 默认（无 Neo4j）：JDK8 跑 PhpGraphSnapshotServiceTest（相同图乱序 → totalChanges=0）。
# 有环境时：再打 /php/graph-diff，要求 summary.totalChanges=0。
#
# 用法：
#   scripts/ci/php-neo4j-graph-equiv.sh
#   PHP_GRAPH_BASE_URL=http://127.0.0.1:8080 PHP_GRAPH_PROJECT_ID=34 \
#     PHP_GRAPH_FROM_BUILD=php-sast:full PHP_GRAPH_TO_BUILD=php-sast:incr \
#     scripts/ci/php-neo4j-graph-equiv.sh
#
# 退出码：0=PASS 或 SKIP（未配 live）；非 0=FAIL
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
JAVA8_HOME="${JAVA8_HOME:-$(/usr/libexec/java_home -v 1.8 2>/dev/null || true)}"
JAVA8_HOME="${JAVA8_HOME:-/Library/Java/JavaVirtualMachines/jdk-1.8.jdk/Contents/Home}"

fail() { echo "PHP_NEO4J_GRAPH_EQUIV=FAIL: $*" >&2; exit 1; }

command -v mvn >/dev/null 2>&1 || fail "mvn 不可用"
[[ -d "$JAVA8_HOME" ]] || fail "JDK8 不存在: $JAVA8_HOME（可用 JAVA8_HOME 覆盖）"

echo "== [1/2] PhpGraphSnapshotServiceTest（规范化 diff）=="
(cd "$ROOT" && JAVA_HOME="$JAVA8_HOME" mvn -q -pl backend-scan-orch test \
  -Dtest=PhpGraphSnapshotServiceTest \
  -DfailIfNoTests=false -Dsurefire.failIfNoSpecifiedTests=false) \
  || fail "PhpGraphSnapshotServiceTest 失败"

if [[ -z "${PHP_GRAPH_BASE_URL:-}" || -z "${PHP_GRAPH_PROJECT_ID:-}" ]]; then
  echo "PHP_NEO4J_GRAPH_EQUIV=PASS (unit). live graph-diff SKIP（未设 PHP_GRAPH_BASE_URL + PHP_GRAPH_PROJECT_ID）"
  exit 0
fi

FROM="${PHP_GRAPH_FROM_BUILD:?set PHP_GRAPH_FROM_BUILD}"
TO="${PHP_GRAPH_TO_BUILD:?set PHP_GRAPH_TO_BUILD}"
URL="${PHP_GRAPH_BASE_URL%/}/php/graph-diff?projectId=${PHP_GRAPH_PROJECT_ID}&fromBuild=${FROM}&toBuild=${TO}"
echo "== [2/2] live graph-diff $URL =="
BODY="$(curl -fsS "$URL")" || fail "graph-diff HTTP 失败"
python3 - "$BODY" <<'PY'
import json, sys
body = json.loads(sys.argv[1])
summary = (body.get("meta") or {}).get("summary") or body.get("summary") or {}
total = int(summary.get("totalChanges") or 0)
if total != 0:
    sys.stderr.write("graph-diff totalChanges=%s body=%s\n" % (total, json.dumps(summary)))
    sys.exit(1)
print("live totalChanges=0")
PY
echo "PHP_NEO4J_GRAPH_EQUIV=PASS"
