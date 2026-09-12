#!/usr/bin/env bash
# PHP SAST 独立评测集测量命令（§12.3/§16.2；TODO-020）：
#   对 eval/php-sast/datasets 下全部标注样例执行 worker，产出指标报告
#   （P0 召回率 / HIGH 误报率 / 解析成功率）至 eval/php-sast/reports/latest.{json,md}。
# 用法：
#   scripts/ci/php-sast-eval-report.sh           # 普通模式：产出报告即退出 0（样例<200 时仅过程参考）
#   scripts/ci/php-sast-eval-report.sh --strict  # 严格模式：样例≥200 且指标达标才退出 0
# 说明：与回归 fixtures 严格分离——fixtures 只防退化，本命令才是统计指标口径（§12.3 末条）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORKER_DIR="$ROOT/php-analysis-worker"
EVAL_DIR="$ROOT/eval/php-sast"

if [ ! -d "$EVAL_DIR/datasets" ] || [ -z "$(ls -A "$EVAL_DIR/datasets" 2>/dev/null)" ]; then
  echo "php-sast-eval: datasets 目录为空，无标注样例可测（参见 eval/php-sast/README.md）"
  exit 0
fi

docker run --rm -e http_proxy= -e https_proxy= -e HTTP_PROXY= -e HTTPS_PROXY= \
  -v "$WORKER_DIR":/app \
  -v "$EVAL_DIR":/eval \
  -w /app \
  composer:2 php /eval/bin/eval-runner.php /eval/datasets /eval/reports "$@"
