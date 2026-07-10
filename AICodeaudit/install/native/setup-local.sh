#!/bin/sh
# 初始化本机配置（开发仓库或打包安装包均适用）
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$INSTALL_DIR/paths.sh"
. "$INSTALL_DIR/prompt-common.sh"
. "$INSTALL_DIR/lib/sync-credentials.sh"

detect_install_layout

MARKER_FILE="$INSTALL_DIR/.install-ai-enabled"
EXAMPLE="$(config_example_file || true)"
LOCAL="$(config_local_file)"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }

if [ $# -gt 0 ]; then
  warn "请勿使用参数，请执行: sh install/native/install.sh"
  exit 1
fi

ai_enabled() {
  [ -f "$MARKER_FILE" ]
}

append_dev_license_defaults() {
  if grep -q 'license.enforcement.enabled' "$LOCAL" 2>/dev/null; then
    return 0
  fi
  cat >>"$LOCAL" <<'EOF'

# --- 本地开发（安装向导默认）---
license.enforcement.enabled=false
license.enforcement.allow-disable-in-dev=true
security.jwt.allow-insecure-dev-secret=true
EOF
  info "已写入本地开发 License/JWT 开关"
}

# 裸机安装包：固定绝对日志路径，避免 user.dir 与 logback / 日志查看 API 不一致
ensure_native_log_directory() {
  if [ "$RELEASE_LAYOUT" -ne 1 ]; then
    return 0
  fi
  log_dir="$ROOT_DIR/backend/logs"
  mkdir -p "$log_dir"
  if grep -q '^app\.logs\.directory=' "$LOCAL" 2>/dev/null; then
    return 0
  fi
  cat >>"$LOCAL" <<EOF

# 系统日志查看与 logback 文件输出（裸机安装固定路径）
app.logs.directory=$log_dir
logging.file.path=$log_dir
EOF
  info "已配置日志目录: $log_dir"
}

mkdir -p "$CONFIG_DIR"

if [ -z "$EXAMPLE" ] || [ ! -f "$EXAMPLE" ]; then
  echo "[ERR] 缺少配置模板 application.properties.example" >&2
  if [ "$RELEASE_LAYOUT" -eq 1 ]; then
    echo "[ERR] 打包安装包应在: $ROOT_DIR/config/application.properties.example" >&2
  else
    echo "[ERR] 源码仓库应在: $ROOT_DIR/backend/src/main/resources/application.properties.example" >&2
  fi
  exit 1
fi

if [ "$RELEASE_LAYOUT" -eq 1 ]; then
  info "检测到打包安装目录: $ROOT_DIR"
else
  info "检测到源码开发目录: $ROOT_DIR"
fi

if [ -f "$LOCAL" ]; then
  warn "已存在配置文件，未覆盖: $LOCAL"
else
  cp "$EXAMPLE" "$LOCAL"
  append_dev_license_defaults
  info "已创建: $LOCAL"
fi

if sync_backend_credentials_verbose; then
  info "后端配置已同步: $LOCAL"
else
  warn "部分凭据未写入，请确认已安装 MySQL/Neo4j/Dify"
fi

ensure_native_log_directory

echo ""
if [ -f "$MYSQL_CREDS_FILE" ] || [ -f "$NEO4J_CREDS_FILE" ]; then
  info "数据库凭据来源:"
  [ -f "$MYSQL_CREDS_FILE" ] && echo "  $MYSQL_CREDS_FILE"
  [ -f "$NEO4J_CREDS_FILE" ] && echo "  $NEO4J_CREDS_FILE"
else
  info "请编辑并填写 MySQL / Neo4j 密码:"
fi
echo "  $LOCAL"
echo ""
info "本地开发可取消注释:"
echo "  license.enforcement.enabled=false"
echo "  license.enforcement.allow-disable-in-dev=true"
echo "  security.jwt.allow-insecure-dev-secret=true"

if [ "$RELEASE_LAYOUT" -eq 1 ]; then
  echo ""
  info "打包安装启动后端:"
  echo "  sh install/native/start-native.sh"
  echo ""
  info "前端静态目录: $FRONTEND_DIR （由 nginx 等托管，/api 反代到 8082）"
fi

if ai_enabled; then
  echo ""
  doc="$DOCS_DIR/install-native-bare-metal.md"
  if [ -f "$doc" ]; then
    warn "已启用 AI：Dify 栈 PostgreSQL/Redis 密码仅用于 Dify 进程，后端仅需 DIFY_API_URL"
  else
    warn "已启用 AI：请先完成 Dify 裸机部署"
  fi
fi

if [ "${AICODEAUDIT_WIZARD:-}" != "1" ]; then
  echo ""
  if prompt_yes_no "是否已编辑好上述配置文件" "n"; then
    info "好的，可继续启动服务"
  else
    info "请编辑后再启动"
  fi
fi
