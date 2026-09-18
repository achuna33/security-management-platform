#!/bin/sh
# 检查非 Docker（本机）安装/开发所需工具
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$INSTALL_DIR/paths.sh"
. "$INSTALL_DIR/lib/services.sh"
. "$INSTALL_DIR/lib/sync-credentials.sh"

detect_install_layout

MARKER_FILE="$INSTALL_DIR/.install-ai-enabled"
ok=0
warn=0
fail=0

check_ok() {
  ok=$((ok + 1))
  printf '  [OK] %s\n' "$1"
}

check_warn() {
  warn=$((warn + 1))
  printf '  [WARN] %s\n' "$1"
}

check_fail() {
  fail=$((fail + 1))
  printf '  [FAIL] %s\n' "$1"
}

info() {
  printf '\033[1;34m[INFO]\033[0m %s\n' "$*"
}

ai_enabled() {
  [ -f "$MARKER_FILE" ]
}

info "AICodeaudit 本机安装前置检查"
if [ "$RELEASE_LAYOUT" -eq 1 ]; then
  info "安装根目录: $ROOT_DIR （打包版）"
else
  info "仓库根目录: $ROOT_DIR"
fi
echo ""

info "── 必需 ──"
java8_bin="$(resolve_java8_bin 2>/dev/null || true)"
if [ -n "$java8_bin" ]; then
  jver="$("$java8_bin" -version 2>&1 | head -n1 | sed -n 's/.*version "\([^"]*\)".*/\1/p')"
  check_ok "Java ${jver}（后端 JDK 8: $java8_bin）"
else
  if command -v java >/dev/null 2>&1; then
    jver="$(java -version 2>&1 | head -n1 | sed -n 's/.*version "\([^"]*\)".*/\1/p')"
    check_fail "系统默认 Java ${jver} 不是后端所需 JDK 8（Neo4j 的 Java 17/21 不能用于后端）"
  else
    check_fail "未找到 Java 8（后端必须使用 JDK 8）"
  fi
fi

if [ "$RELEASE_LAYOUT" -eq 0 ]; then
  if command -v mvn >/dev/null 2>&1; then
    check_ok "Maven $(mvn -version 2>/dev/null | head -n1 | sed 's/Apache Maven //')"
  else
    check_fail "未找到 mvn（Maven 3.6+）"
  fi
  if command -v node >/dev/null 2>&1; then
    check_ok "Node $(node -v 2>/dev/null)"
  else
    check_fail "未找到 node（前端开发需 Node.js 18+）"
  fi
  if command -v npm >/dev/null 2>&1; then
    check_ok "npm $(npm -v 2>/dev/null)"
  else
    check_fail "未找到 npm"
  fi
else
  if [ -f "$JAR_PATH" ]; then
    check_ok "后端 JAR: $JAR_PATH"
  else
    check_fail "缺少后端 JAR: $JAR_PATH"
  fi
fi

if command -v mysql >/dev/null 2>&1; then
  check_ok "mysql 客户端"
elif command -v mariadb >/dev/null 2>&1; then
  check_ok "mariadb 客户端"
else
  check_warn "未找到 mysql/mariadb 客户端"
fi

if port_open 3306; then
  check_ok "MySQL 监听 3306"
else
  check_fail "MySQL 未监听 3306"
fi

if port_open 7687; then
  check_ok "Neo4j bolt 7687"
else
  check_fail "Neo4j 未监听 7687"
fi

local_props="$(config_local_file)"
if [ -f "$local_props" ]; then
  check_ok "本地配置已存在: $local_props"
else
  check_fail "未找到本地配置（运行 sh install/native/setup-local.sh）"
fi

info ""
info "── 凭据同步 ──"
if [ -f "$local_props" ]; then
  if ! verify_installed_credentials; then
    check_fail "凭据未正确同步，请执行: sh install/native/retry-install.sh config && sh install/native/restart.sh"
  fi
else
  check_warn "跳过凭据校验（缺少 application-local.properties）"
fi

info ""
info "── 推荐 ──"
if command -v cypher-shell >/dev/null 2>&1; then
  check_ok "cypher-shell（Neo4j）"
else
  check_warn "未找到 cypher-shell"
fi

if command -v curl >/dev/null 2>&1; then
  check_ok "curl"
else
  check_warn "未找到 curl"
fi

if command -v nginx >/dev/null 2>&1; then
  check_ok "nginx"
else
  check_warn "未找到 nginx（前端需反代）"
fi

codeql_cli="${CODEQL_CLI_PATH:-$ROOT_DIR/tools/codeql/codeql}"
if [ -x "$codeql_cli" ]; then
  check_ok "CodeQL CLI: $codeql_cli"
else
  check_warn "未找到 CodeQL CLI（可选）"
fi

info ""
info "── AI（自建 Agent）──"
check_ok "不检查 Dify 栈；模型凭据在设置 → AI 模型配置"

if port_open 8082; then
  check_ok "AICodeaudit 后端 8082"
else
  check_warn "后端未监听 8082"
fi

if port_open 8081; then
  check_ok "前端/nginx 8081"
else
  check_warn "前端未监听 8081"
fi

if [ "$fail" -gt 0 ]; then
  info "结果: ${fail} 项未通过。详见 docs/install-native.md"
  exit 1
fi
if [ "$warn" -gt 0 ]; then
  info "结果: 必需项已通过，${warn} 项建议补全。"
  exit 0
fi
info "结果: 全部检查通过。"
exit 0
