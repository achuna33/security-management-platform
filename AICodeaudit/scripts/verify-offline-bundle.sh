#!/bin/sh
# 校验完全离线安装包是否齐全（安装前或打包后执行）
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
INSTALL_DIR="$ROOT/install/native"

export ROOT_DIR="$ROOT"
export INSTALL_DIR="$INSTALL_DIR"
export RELEASE_LAYOUT=1
export AICODEAUDIT_OFFLINE=1

. "$INSTALL_DIR/os-detect.sh"
. "$INSTALL_DIR/lib/services.sh"
. "$INSTALL_DIR/lib/offline-packages.sh"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

info "完全离线安装包校验: $ROOT"
info "搜索目录: install.sh 同级 → install/native → third-party/"
echo ""

if offline_preflight_check; then
  info "校验通过，可执行: sudo sh install.sh"
  exit 0
fi

err "校验未通过，请补齐缺失项后重试"
err "生成完全离线包: BUILD_OFFLINE_FULL=1 sh scripts/pack-aicodeaudit-bundle.sh"
exit 1
