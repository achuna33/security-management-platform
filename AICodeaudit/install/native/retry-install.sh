#!/bin/sh
# 重新安装失败或未完成的组件
#
# 用法:
#   sh install/native/retry-install.sh              # 重试 .install-status 中标记为 fail 的项
#   sh install/native/retry-install.sh runtime      # 仅重试运行环境
#   sh install/native/retry-install.sh dify         # 仅 Dify 栈
#   sh install/native/retry-install.sh mysql        # 仅 MySQL
#   sh install/native/retry-install.sh neo4j        # 仅 Neo4j
#   sh install/native/retry-install.sh db           # MySQL + Neo4j
#   sh install/native/retry-install.sh config       # 本地配置
#   sh install/native/retry-install.sh start        # 启动服务
#   sh install/native/retry-install.sh check        # 环境检查
#   sh install/native/retry-install.sh all          # 按顺序重跑全部步骤
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$INSTALL_DIR/paths.sh"
. "$INSTALL_DIR/prompt-common.sh"
. "$INSTALL_DIR/lib/install-status.sh"
. "$INSTALL_DIR/lib/retry.sh"

export AICODEAUDIT_NONINTERACTIVE="${AICODEAUDIT_NONINTERACTIVE:-}"

detect_install_layout

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
retry_warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
retry_err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

step_runtime() {
  AICODEAUDIT_WIZARD=1 sh "$INSTALL_DIR/install-runtime.sh"
}

step_dify() {
  AICODEAUDIT_WIZARD=1 sh "$INSTALL_DIR/install-dify-baremetal.sh"
}

step_mysql() {
  INSTALL_DO_MYSQL=1 INSTALL_DO_NEO4J=0 INSTALL_DO_CHECK=0 \
    sh "$INSTALL_DIR/install-deps-baremetal.sh"
}

step_neo4j() {
  INSTALL_DO_MYSQL=0 INSTALL_DO_NEO4J=1 INSTALL_DO_CHECK=0 \
    sh "$INSTALL_DIR/install-deps-baremetal.sh"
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

run_one_step() {
  _key="$1"
  case "$_key" in
    runtime) run_step_with_retry runtime "运行环境" step_runtime ;;
    dify) run_step_with_retry dify "Dify 栈" step_dify ;;
    mysql) run_step_with_retry mysql "MySQL" step_mysql ;;
    neo4j) run_step_with_retry neo4j "Neo4j" step_neo4j ;;
    db)
      run_step_with_retry mysql "MySQL" step_mysql || return 1
      run_step_with_retry neo4j "Neo4j" step_neo4j || return 1
      install_status_set db ok
      ;;
    config) run_step_with_retry config "本地配置" step_config ;;
    start) run_step_with_retry start "服务启动" step_start ;;
    check) run_step_with_retry check "环境检查" step_check ;;
    *)
      retry_err "未知组件: $_key"
      retry_err "可选: runtime dify mysql neo4j db config start check all failed"
      return 1
      ;;
  esac
}

usage() {
  cat <<EOF
用法: sh install/native/retry-install.sh [组件...]

组件:
  runtime   JDK / curl / git / nginx / Node
  dify      PostgreSQL / Redis / Weaviate / Dify 源码
  mysql     MySQL 业务库
  neo4j     Neo4j 图数据库
  db        mysql + neo4j
  config    application-local.properties
  start     启动全部服务
  check     check-prereqs 检查
  all       按顺序重跑以上全部
  failed    仅重试上次 install.sh 标记为 fail 的项（默认）

示例:
  sh install/native/retry-install.sh neo4j
  sh install/native/retry-install.sh failed
EOF
}

TARGET="${1:-failed}"
if [ "$TARGET" = "-h" ] || [ "$TARGET" = "--help" ]; then
  usage
  exit 0
fi

FAIL=0

info "AICodeaudit 组件重试安装"
if [ -f "$STATUS_FILE" ]; then
  info "当前状态:"
  install_status_summary
  echo ""
fi

if [ $# -eq 0 ] || [ "$TARGET" = "failed" ]; then
  _found=0
  for _step in runtime dify db mysql neo4j config start check; do
    if install_status_is_failed "$_step"; then
      _found=1
      info "重试: $_step"
      run_one_step "$_step" || FAIL=1
      echo ""
    fi
  done
  if [ "$_found" -eq 0 ]; then
    if [ $# -eq 0 ] && [ ! -f "$STATUS_FILE" ]; then
      retry_err "未找到 $STATUS_FILE，请指定组件，例如: sh install/native/retry-install.sh neo4j"
      usage
      exit 1
    fi
    info "没有标记为 fail 的组件；可用: sh install/native/retry-install.sh all"
    exit 0
  fi
elif [ "$TARGET" = "all" ]; then
  for _step in runtime dify db config start check; do
    info "── $_step ──"
    run_one_step "$_step" || FAIL=1
    echo ""
  done
else
  while [ $# -gt 0 ]; do
    run_one_step "$1" || FAIL=1
    shift
  done
fi

echo ""
if [ "$FAIL" -eq 0 ]; then
  info "重试完成"
  exit 0
fi

retry_err "部分组件仍未成功"
info "状态文件: $STATUS_FILE"
exit 1
