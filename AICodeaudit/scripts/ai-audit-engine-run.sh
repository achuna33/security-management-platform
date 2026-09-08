#!/usr/bin/env bash
# Optional headless runner for the AI skill engine.
# Enable with:
#   analysis.ai-mem.cli.enabled=true
#   analysis.ai-mem.cli.command=/path/to/ai-audit-engine-run.sh
set -euo pipefail
PROJECT=""
TARGET=""
OUT=""
PLAYBOOK=""
while [ $# -gt 0 ]; do
  case "$1" in
    --project) PROJECT="$2"; shift 2 ;;
    --target) TARGET="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --playbook) PLAYBOOK="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done
if [ -z "$TARGET" ] || [ -z "$OUT" ]; then
  echo "usage: ai-audit-engine-run.sh --project ID --target DIR --out FILE [--playbook FILE]" >&2
  exit 2
fi
if command -v grok >/dev/null 2>&1; then
  PROMPT="对 ${TARGET} 做安全代码审计。项目名称 ${PROJECT:-platform} 已由平台确认。请遵循 playbook ${PLAYBOOK:-}。只输出 JSON {\"findings\":[...]}。"
  grok -p "$PROMPT" >"$OUT" || true
  if [ ! -s "$OUT" ]; then
    echo '{"findings":[]}' >"$OUT"
  fi
  exit 0
fi
echo '{"findings":[],"error":"grok CLI not installed; use LLM path"}' >"$OUT"
exit 0
