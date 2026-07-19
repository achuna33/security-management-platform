#!/bin/sh
# 纯裸机一键安装：运行环境 + Dify + MySQL/Neo4j + 配置 + 启动
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$INSTALL_DIR/paths.sh"
. "$INSTALL_DIR/prompt-common.sh"
. "$INSTALL_DIR/os-detect.sh"
. "$INSTALL_DIR/lib/services.sh"
. "$INSTALL_DIR/lib/install-status.sh"
. "$INSTALL_DIR/lib/install-secrets.sh"

export AICODEAUDIT_NONINTERACTIVE="${AICODEAUDIT_NONINTERACTIVE:-}"

detect_install_layout
install_log_init

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

. "$INSTALL_DIR/lib/offline-packages.sh"

# 打包版：
# - RHEL 系默认“仓库优先，失败回退离线包”
# - 其他平台仍默认完全离线/严格校验
# 源码开发默认在线
PKG_MANAGER="$(detect_pkg 2>/dev/null || true)"
if [ "${AICODEAUDIT_OFFLINE+x}" != "x" ]; then
  if [ "$RELEASE_LAYOUT" -eq 1 ]; then
    case "$PKG_MANAGER" in
      dnf|yum) export AICODEAUDIT_OFFLINE=0 ;;
      *) export AICODEAUDIT_OFFLINE=1 ;;
    esac
  else
    export AICODEAUDIT_OFFLINE=0
  fi
fi

. "$INSTALL_DIR/lib/retry.sh"

if [ $# -gt 0 ]; then
  warn "本向导仅支持终端交互，请勿带参数。"
  warn "请执行: sh install/native/install.sh"
  warn "补装失败组件: sh install/native/retry-install.sh"
  exit 1
fi

FAIL=0

step_runtime() {
  AICODEAUDIT_WIZARD=1 sh "$INSTALL_DIR/install-runtime.sh"
}

step_dify() {
  AICODEAUDIT_WIZARD=1 sh "$INSTALL_DIR/install-dify-baremetal.sh"
}

step_db() {
  INSTALL_DO_MYSQL=1 INSTALL_DO_NEO4J=1 INSTALL_DO_CHECK=0 \
    sh "$INSTALL_DIR/install-deps-baremetal.sh"
}

step_config() {
  AICODEAUDIT_WIZARD=1 sh "$INSTALL_DIR/setup-local.sh"
}

step_start() {
  sh "$INSTALL_DIR/start-native.sh"
}

step_check() {
  sh "$INSTALL_DIR/check-prereqs.sh"
}

info "=========================================="
info "  AICodeaudit 裸机一键安装"
if [ "$RELEASE_LAYOUT" -eq 1 ]; then
  info "  安装目录: $ROOT_DIR （打包版）"
else
  info "  仓库: $ROOT_DIR （源码）"
fi
if aicodeaudit_offline_install; then
  info "  模式: 完全离线（不访问 PyPI/npm/GitHub/yum 远程源）"
  info "  离线包搜索: install.sh 同级 → install/native → third-party/"
elif [ "$RELEASE_LAYOUT" -eq 1 ] && { [ "$PKG_MANAGER" = "dnf" ] || [ "$PKG_MANAGER" = "yum" ]; }; then
  info "  模式: yum/dnf 源优先，失败回退离线包（AICODEAUDIT_OFFLINE=0）"
else
  info "  模式: 在线（AICODEAUDIT_OFFLINE=0）"
fi
info "  推荐: sudo sh install/native/install.sh"
info "  失败重试: sh install/native/retry-install.sh"
info "=========================================="
info "  随机凭据见: $INSTALL_LOG_FILE"
info "  数据库密码汇总: $INSTALL_CREDENTIALS_FILE"
info "=========================================="
echo ""

if aicodeaudit_offline_install; then
  info "【预检】完全离线资源"
  if ! offline_preflight_check; then
    err "离线资源不完整，请补齐上述文件后重试。"
    err "打包完全离线安装包: BUILD_OFFLINE_FULL=1 sh scripts/pack-aicodeaudit-bundle.sh"
    exit 1
  fi
  info "离线资源预检通过"
  echo ""
fi

# ── 1/5 运行环境 ──
info "【1/5】运行环境（JDK / curl / git / nginx / Node）"
if run_step_with_retry runtime "运行环境" step_runtime; then
  info "运行环境 OK"
else
  FAIL=1
fi
prompt_continue
echo ""

# ── 2/5 Dify 全栈 ──
info "【2/5】Dify 栈（PostgreSQL / Redis / Weaviate / 源码）"
if run_step_with_retry dify "Dify 栈" step_dify; then
  info "Dify 组件 OK"
else
  warn "Dify 安装未完全成功，AI 功能可能受限"
  FAIL=1
fi
prompt_continue
echo ""

# ── 3/5 MySQL + Neo4j ──
info "【3/5】AICodeaudit 数据库（MySQL + Neo4j）"
if run_step_with_retry db "数据库（MySQL + Neo4j）" step_db; then
  info "数据库 OK"
else
  err "数据库安装失败"
  FAIL=1
fi
prompt_continue
echo ""

# ── 4/5 本地配置 ──
info "【4/5】生成本地配置"
if run_step_with_retry config "本地配置" step_config; then
  :
else
  FAIL=1
fi
prompt_continue
echo ""

# ── 5/5 启动与验证 ──
info "【5/5】启动服务并验证"
if run_step_with_retry start "服务启动" step_start; then
  info "启动脚本完成"
else
  err "启动失败"
  FAIL=1
fi

echo ""
if run_step_with_retry check "环境检查" step_check; then
  info "环境检查通过"
else
  warn "环境检查未完全通过"
  FAIL=1
fi

echo ""
if [ -f "$STATUS_FILE" ]; then
  info "安装步骤状态:"
  install_status_summary
  echo ""
fi

if [ "$FAIL" -eq 0 ]; then
  info "========== 安装完成 =========="
  info "访问: http://127.0.0.1:8081/"
  info "Dify API: http://127.0.0.1:5001"
  info "数据库密码汇总: $INSTALL_CREDENTIALS_FILE"
  info "状态: sh install/native/status-native.sh"
  info "停止: sh install/native/stop-native.sh"
  exit 0
fi

err "========== 安装未完全成功，请查看上方日志 =========="
info "重试失败组件: sh install/native/retry-install.sh"
info "或指定组件:   sh install/native/retry-install.sh runtime|dify|mysql|neo4j|db|config|start"
exit 1
