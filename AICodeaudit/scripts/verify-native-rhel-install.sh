#!/bin/sh
# 验证 RHEL/CentOS 裸机安装结果（端口 + HTTP + check-prereqs）
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/release-common.sh"

ROOT_DIR="$(release_root_dir)"
INSTALL_DIR="${NATIVE_INSTALL_DIR:-$ROOT_DIR/install/native}"

if [ -f "$ROOT_DIR/backend/code-audit-backend.jar" ]; then
  INSTALL_DIR="$ROOT_DIR/install/native"
elif [ -f "$ROOT_DIR/Releases/dist/aicodeaudit-native-$(resolve_release_version)/install/native/check-prereqs.sh" ]; then
  INSTALL_DIR="$ROOT_DIR/Releases/dist/aicodeaudit-native-$(resolve_release_version)/install/native"
fi

if [ ! -f "$INSTALL_DIR/check-prereqs.sh" ]; then
  printf '\033[1;31m[ERR ]\033[0m 未找到 install/native: %s\n' "$INSTALL_DIR" >&2
  exit 1
fi

. "$INSTALL_DIR/lib/services.sh"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

FAIL=0

check_port() {
  name="$1"
  port="$2"
  if port_open "$port"; then
    info "[OK] $name 监听 $port"
  else
    err "[FAIL] $name 未监听 $port"
    FAIL=1
  fi
}

info "AICodeaudit native 安装验证"
echo ""

check_port "MySQL" 3306
check_port "Neo4j" 7687
check_port "Dify API" 5001
check_port "AICodeaudit 后端" 8082
check_port "前端/nginx" 8081

echo ""
if command -v curl >/dev/null 2>&1; then
  if curl -fsS --max-time 10 "http://127.0.0.1:8081/api/license/status" >/dev/null 2>&1; then
    info "[OK] HTTP /api/license/status"
  else
    err "[FAIL] HTTP /api/license/status 不可达"
    FAIL=1
  fi
else
  info "[WARN] 未安装 curl，跳过 HTTP 探活"
fi

echo ""
if sh "$INSTALL_DIR/check-prereqs.sh"; then
  info "[OK] check-prereqs 通过"
else
  err "[FAIL] check-prereqs 未通过"
  FAIL=1
fi

if [ -x "$INSTALL_DIR/status-native.sh" ] || [ -f "$INSTALL_DIR/status-native.sh" ]; then
  echo ""
  sh "$INSTALL_DIR/status-native.sh" || true
fi

echo ""
if [ "$FAIL" -eq 0 ]; then
  info "验证通过"
  exit 0
fi
err "验证失败"
exit 1
