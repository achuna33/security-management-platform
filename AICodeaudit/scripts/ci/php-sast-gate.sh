#!/usr/bin/env bash
#
# PHP SAST CI 门禁（docs/php-commercial-grade-sast-execution-guide.md §12.3）
#
# 用法:
#   scripts/ci/php-sast-gate.sh          # 默认门禁：worker 全量 + scan-orch Php*Test
#   scripts/ci/php-sast-gate.sh --full   # 追加 scan-orch 模块全量回归
#
# 依赖: docker（composer:2 镜像）、mvn、JDK8（JAVA8_HOME 可覆盖路径）
# 退出码: 0=PASS，非 0=FAIL（CI 按退出码判门禁）

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORKER="$ROOT/php-analysis-worker"
JAVA8_HOME="${JAVA8_HOME:-$($HOME/usr/libexec/java_home -v 1.8 2>/dev/null || true)}"
JAVA8_HOME="${JAVA8_HOME:-/Library/Java/JavaVirtualMachines/jdk-1.8.jdk/Contents/Home}"
FULL=0
[[ "${1:-}" == "--full" ]] && FULL=1

fail() { echo "PHP_SAST_GATE=FAIL: $*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || fail "docker 不可用"
command -v mvn >/dev/null 2>&1 || fail "mvn 不可用"
[[ -d "$JAVA8_HOME" ]] || fail "JDK8 不存在: $JAVA8_HOME（可用 JAVA8_HOME 覆盖）"

echo "== PHP SAST GATE [1/2] php-analysis-worker（docker composer:2）=="
docker run --rm -v "$WORKER":/app -w /app composer:2 vendor/bin/phpunit tests \
  || fail "worker 测试失败（含污点矩阵/校准集 php-taint-confidence-calibration/v1/HTTP 契约）"

echo "== PHP SAST GATE [2/2] backend-scan-orch Php*Test（JDK8）=="
(cd "$ROOT" && JAVA_HOME="$JAVA8_HOME" mvn -q -pl backend-scan-orch test \
  -Dtest='Php*Test' -DfailIfNoTests=false -Dsurefire.failIfNoSpecifiedTests=false) \
  || fail "scan-orch Php*Test 失败"

if [[ "$FULL" == "1" ]]; then
  echo "== PHP SAST GATE [extra] backend-scan-orch 全量回归（JDK8）=="
  (cd "$ROOT" && JAVA_HOME="$JAVA8_HOME" mvn -q -pl backend-scan-orch test) \
    || fail "scan-orch 全量回归失败"

  # 独立评测集指标报告（§12.3「测量命令进 CI」）：INFO 不阻断——样例补齐 ≥200 后
  # 由 TODO-020 收口改为 --strict（达标线召回≥85%/误报≤20%/解析≥95%）
  echo "== PHP SAST GATE [extra] 独立评测集指标报告（INFO，不阻断）=="
  "$ROOT/scripts/ci/php-sast-eval-report.sh" \
    || echo "php-sast-eval-report 产出失败（不阻断门禁，详见 eval/php-sast/reports/）"

  echo "== PHP SAST GATE [extra] M-R1 图等价（单元；live Neo4j 需环境变量）=="
  "$ROOT/scripts/ci/php-neo4j-graph-equiv.sh" \
    || fail "php-neo4j-graph-equiv 失败"
fi

echo "PHP_SAST_GATE=PASS"
