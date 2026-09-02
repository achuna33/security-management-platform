#!/bin/sh
# 重启 AICodeaudit 裸机服务（先停后启，会重新加载 nginx 配置）
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }

info "重启 AICodeaudit 裸机服务..."
sh "$INSTALL_DIR/stop-native.sh"
sh "$INSTALL_DIR/start-native.sh"
info "重启完成"
