#!/usr/bin/env bash
# 兼容入口：转发到统一开发脚本
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cmd="${1:-start}"
case "$cmd" in
  start|stop|restart|status|logs|-h|--help|help)
    exec "${ROOT}/scripts/dev-integrated.sh" "$cmd" frontends
    ;;
  *)
    exec "${ROOT}/scripts/dev-integrated.sh" "$cmd" frontends
    ;;
esac
