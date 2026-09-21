#!/usr/bin/env bash
#
# M-R1 / TODO-035：PHP 图查询四端点 p95。
# 未配置 PHP_GRAPH_BASE_URL + PHP_GRAPH_PROJECT_ID 时 SKIP（不假装 10 万行已压测）。
#
# 用法：
#   PHP_GRAPH_BASE_URL=http://127.0.0.1:8080 PHP_GRAPH_PROJECT_ID=34 \
#     PHP_GRAPH_METHOD='php:app/Http/Controllers/UserController.php#store' \
#     PHP_GRAPH_FROM='php:a.php#A::run' PHP_GRAPH_TO='php:b.php#B::sink' \
#     scripts/ci/php-neo4j-query-perf.sh
#
# SLA：p95 < 500ms；maxHops=8；neighborhood hops=2。
set -euo pipefail

if [[ -z "${PHP_GRAPH_BASE_URL:-}" || -z "${PHP_GRAPH_PROJECT_ID:-}" ]]; then
  echo "PHP_NEO4J_QUERY_PERF=SKIP（未设 PHP_GRAPH_BASE_URL + PHP_GRAPH_PROJECT_ID；10 万行 SLA 未宣称）"
  exit 0
fi

BASE="${PHP_GRAPH_BASE_URL%/}"
PID="$PHP_GRAPH_PROJECT_ID"
METHOD="${PHP_GRAPH_METHOD:-php:src/index.php#index}"
FROM="${PHP_GRAPH_FROM:-$METHOD}"
TO="${PHP_GRAPH_TO:-$METHOD}"
ROUNDS="${PHP_GRAPH_ROUNDS:-30}"
SLA_MS="${PHP_GRAPH_SLA_MS:-500}"

fail() { echo "PHP_NEO4J_QUERY_PERF=FAIL: $*" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || fail "curl 不可用"
command -v python3 >/dev/null 2>&1 || fail "python3 不可用"

measure() {
  local name="$1" url="$2"
  python3 - "$name" "$url" "$ROUNDS" "$SLA_MS" <<'PY'
import json, sys, time, urllib.request
name, url, rounds, sla = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
samples = []
for _ in range(rounds):
    t0 = time.time()
    try:
        urllib.request.urlopen(url, timeout=30).read()
    except Exception as e:
        sys.stderr.write("%s request failed: %s\n" % (name, e))
        sys.exit(1)
    samples.append((time.time() - t0) * 1000.0)
samples.sort()
idx = max(0, int(round(0.95 * (len(samples) - 1))))
p95 = samples[idx]
verdict = "PASS" if p95 < sla else "FAIL"
print("| %s | %.1f | %s |" % (name, p95, verdict))
if p95 >= sla:
    sys.exit(2)
PY
}

echo "| 端点 | p95 ms | 判定 |"
echo "|---|---:|---|"
FAIL=0
measure "entry-chains" \
  "${BASE}/php/entry-chains?projectId=${PID}&method=${METHOD}&maxHops=8" || FAIL=1
measure "paths" \
  "${BASE}/php/paths?projectId=${PID}&from=${FROM}&to=${TO}&maxHops=8" || FAIL=1
measure "neighborhood" \
  "${BASE}/php/neighborhood?projectId=${PID}&method=${METHOD}&hops=2" || FAIL=1
measure "graph-stats" \
  "${BASE}/php/graph-stats?projectId=${PID}" || FAIL=1

if [[ "$FAIL" -ne 0 ]]; then
  fail "至少一端点 p95 >= ${SLA_MS}ms"
fi
echo "PHP_NEO4J_QUERY_PERF=PASS (p95 < ${SLA_MS}ms, rounds=${ROUNDS})"
