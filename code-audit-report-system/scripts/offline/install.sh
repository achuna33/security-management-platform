#!/usr/bin/env bash
# 兼容入口：转发到一键安装（含 MySQL）
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$ROOT/一键安装.sh" "$@"
