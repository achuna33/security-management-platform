#!/bin/sh
# 卸载 AICodeaudit 裸机安装（默认保留数据库与 Dify 数据）
#
# 用法:
#   sh install/native/uninstall.sh                 # 停服务，清理 pid/日志/安装状态
#   sh install/native/uninstall.sh --config        # 另删 application-local 与 install 凭据文件
#   sh install/native/uninstall.sh --app-data      # 另删后端 uploads/logs
#   sh install/native/uninstall.sh --dify          # 另删 Dify 源码目录（见 .dify-install.env）
#   sh install/native/uninstall.sh --purge         # --config + --app-data
#   sh install/native/uninstall.sh --all           # --purge + --dify
#   sh install/native/uninstall.sh --services      # 停止并禁用 MySQL/Neo4j/PostgreSQL/Redis
#   sh install/native/uninstall.sh --packages      # 卸载上述系统包（需 root，慎用）
#   sh install/native/uninstall.sh --db-data       # 另删 MySQL/Neo4j/PostgreSQL/Redis/Weaviate 数据（危险）
#   sh install/native/uninstall.sh --runtime       # 另删离线安装的 /opt/java/jdk-21、/opt/weaviate 等
#   sh install/native/uninstall.sh --install-dir   # 最后删除当前 AICodeaudit 安装目录
#   sh install/native/uninstall.sh --stack         # --services + --packages（移除依赖栈，不删数据库数据）
#   sh install/native/uninstall.sh --full --yes    # 最大清理：应用/配置/数据/依赖/安装目录
set -eu

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$INSTALL_DIR/paths.sh"
. "$INSTALL_DIR/prompt-common.sh"
. "$INSTALL_DIR/os-detect.sh"
. "$INSTALL_DIR/lib/services.sh"

detect_install_layout

REMOVE_CONFIG=0
REMOVE_APP_DATA=0
REMOVE_DIFY=0
STOP_SERVICES=0
REMOVE_PACKAGES=0
REMOVE_DB_DATA=0
REMOVE_RUNTIME=0
REMOVE_INSTALL_DIR=0
ASSUME_YES=0

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

usage() {
  cat <<EOF
用法: sh install/native/uninstall.sh [选项]

  停止 AICodeaudit / Dify / nginx 进程，并按选项清理文件。
  默认保留 MySQL、Neo4j、PostgreSQL、Redis 等系统服务及其数据。

  --config       删除 application-local.properties 与 install/native/. *-install.env
  --app-data     删除后端 uploads、logs（若存在）
  --dify         删除 Dify 安装目录（不卸载 PostgreSQL/Redis）
  --purge        等同 --config --app-data
  --all          等同 --purge --dify
  --services     停止并禁用 mysqld neo4j postgresql redis（及 weaviate）
  --packages     卸载 mysql-server neo4j postgresql-server redis 等系统包
  --db-data      删除 MySQL/Neo4j/PostgreSQL/Redis/Weaviate 数据目录（危险）
  --runtime      删除离线安装的 /opt/java/jdk-21、/opt/weaviate、相关 systemd 单元
  --install-dir  删除当前 AICodeaudit 安装目录（最后执行）
  --stack        等同 --services --packages（移除依赖栈，不删数据库数据）
  --full         等同 --all --services --packages --db-data --runtime --install-dir
  --yes          跳过确认（适合脚本环境）
  -h, --help     显示帮助
EOF
}

safe_rm_path() {
  _path="$1"
  [ -n "$_path" ] || return 0
  case "$_path" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/opt|/proc|/root|/run|/sbin|/sys|/tmp|/usr|/var)
      warn "跳过危险路径: $_path"
      return 0
      ;;
  esac
  if [ -e "$_path" ] || [ -L "$_path" ]; then
    run_privileged rm -rf "$_path" 2>/dev/null || warn "删除失败: $_path"
    info "已删除 $_path"
  fi
}

stop_system_services() {
  if ! systemctl_available; then
    warn "无 systemd，跳过系统服务停止"
    return 0
  fi
  info "停止并禁用系统服务..."
  for _unit in squid weaviate neo4j postgresql redis mysqld mariadb mysql; do
    run_privileged systemctl stop "$_unit" 2>/dev/null || true
    run_privileged systemctl disable "$_unit" 2>/dev/null || true
  done
  info "已停止: squid weaviate mysqld/mariadb mysql neo4j postgresql redis（若曾安装）"
}

unmount_sandbox_rootfs() {
  _rootfs="$1"
  [ -n "$_rootfs" ] && [ -d "$_rootfs" ] || return 0
  if [ -r /proc/self/mounts ]; then
    awk -v p="$_rootfs" '$2 == p || index($2,p "/")==1 {print $2}' /proc/self/mounts \
      | sort -r \
      | while IFS= read -r _mnt; do
          [ -n "$_mnt" ] || continue
          run_privileged umount -R "$_mnt" 2>/dev/null \
            || run_privileged umount -l "$_mnt" 2>/dev/null \
            || true
        done
  fi
  run_privileged umount -R "$_rootfs/dev" 2>/dev/null \
    || run_privileged umount -l "$_rootfs/dev" 2>/dev/null \
    || true
  run_privileged umount "$_rootfs/proc" 2>/dev/null \
    || run_privileged umount -l "$_rootfs/proc" 2>/dev/null \
    || true
  run_privileged umount -R "$_rootfs" 2>/dev/null \
    || run_privileged umount -l "$_rootfs" 2>/dev/null \
    || true
}

remove_system_packages() {
  _pkg="$(detect_pkg 2>/dev/null || true)"
  info "卸载系统包..."
  case "$_pkg" in
    dnf|yum)
      run_privileged "$_pkg" remove -y --noautoremove \
        neo4j \
        mysql-server mysql \
        postgresql-server postgresql-contrib postgresql \
        redis squid nginx nodejs \
        python3.11 python3.11-pip \
        java-1.8.0-openjdk-headless \
        java-11-openjdk-headless \
        java-17-openjdk-headless \
        2>/dev/null || warn "部分包卸载失败，见上方 dnf 输出"
      ;;
    apt)
      run_privileged env DEBIAN_FRONTEND=noninteractive apt-get remove -y \
        neo4j mysql-server postgresql postgresql-contrib redis-server 2>/dev/null || true
      ;;
    brew)
      run_brew services stop neo4j mysql postgresql@15 redis 2>/dev/null || true
      run_brew uninstall neo4j mysql postgresql@15 redis 2>/dev/null || true
      ;;
    *)
      warn "未知包管理器，跳过 --packages"
      return 1
      ;;
  esac
  info "已尝试卸载 MySQL / Neo4j / PostgreSQL / Redis 系统包"
}

remove_runtime_artifacts() {
  info "清理离线运行时文件..."
  if systemctl_available; then
    run_privileged systemctl stop weaviate 2>/dev/null || true
    run_privileged systemctl disable weaviate 2>/dev/null || true
    run_privileged systemctl stop squid 2>/dev/null || true
    run_privileged systemctl disable squid 2>/dev/null || true
  fi
  safe_rm_path /etc/systemd/system/weaviate.service
  safe_rm_path /etc/squid/squid.conf
  safe_rm_path /etc/weaviate/aicodeaudit.env
  safe_rm_path /etc/systemd/system/neo4j.service.d/aicodeaudit-java.conf
  safe_rm_path /etc/systemd/system/neo4j.service.d/aicodeaudit-java11.conf
  safe_rm_path /opt/weaviate
  safe_rm_path /opt/java/jdk-21
  safe_rm_path /opt/neo4j
  safe_rm_path /usr/local/bin/java21
  safe_rm_path /usr/local/bin/uv
  safe_rm_path /usr/local/bin/neo4j
  safe_rm_path /usr/local/bin/neo4j-admin
  safe_rm_path /usr/local/bin/cypher-shell
  if systemctl_available; then
    run_privileged systemctl daemon-reload 2>/dev/null || true
  fi
}

remove_database_data() {
  warn "准备删除数据库数据目录。此操作不可恢复。"
  stop_system_services
  for _path in \
    /var/lib/mysql \
    /var/lib/pgsql \
    /var/lib/postgresql \
    /var/lib/neo4j \
    /var/log/neo4j \
    /var/lib/redis \
    /opt/neo4j/data \
    /opt/neo4j/logs \
    /opt/weaviate/data \
    /var/lib/weaviate; do
    safe_rm_path "$_path"
  done
}

remove_install_directory() {
  _root="$ROOT_DIR"
  info "将删除安装目录: $_root"
  unmount_sandbox_rootfs "$_root/dify/sandbox/rootfs"
  # 先切到 /，避免当前脚本执行目录被删除时产生奇怪行为。
  cd / 2>/dev/null || true
  safe_rm_path "$_root"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --config) REMOVE_CONFIG=1; shift ;;
    --app-data) REMOVE_APP_DATA=1; shift ;;
    --dify) REMOVE_DIFY=1; shift ;;
    --purge) REMOVE_CONFIG=1; REMOVE_APP_DATA=1; shift ;;
    --all) REMOVE_CONFIG=1; REMOVE_APP_DATA=1; REMOVE_DIFY=1; shift ;;
    --services) STOP_SERVICES=1; shift ;;
    --packages) REMOVE_PACKAGES=1; shift ;;
    --db-data) REMOVE_DB_DATA=1; STOP_SERVICES=1; shift ;;
    --runtime) REMOVE_RUNTIME=1; shift ;;
    --install-dir) REMOVE_INSTALL_DIR=1; shift ;;
    --stack) STOP_SERVICES=1; REMOVE_PACKAGES=1; shift ;;
    --full) REMOVE_CONFIG=1; REMOVE_APP_DATA=1; REMOVE_DIFY=1; STOP_SERVICES=1; REMOVE_PACKAGES=1; REMOVE_DB_DATA=1; REMOVE_RUNTIME=1; REMOVE_INSTALL_DIR=1; shift ;;
    --yes|-y) ASSUME_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) err "未知参数: $1"; usage; exit 1 ;;
  esac
done

if [ "$ASSUME_YES" = "1" ]; then
  export AICODEAUDIT_NONINTERACTIVE=1
fi

if [ "$REMOVE_PACKAGES" = "1" ] || [ "$STOP_SERVICES" = "1" ] || [ "$REMOVE_DIFY" = "1" ] || [ "$REMOVE_CONFIG" = "1" ] || [ "$REMOVE_DB_DATA" = "1" ] || [ "$REMOVE_RUNTIME" = "1" ] || [ "$REMOVE_INSTALL_DIR" = "1" ]; then
  if [ "$ASSUME_YES" = "0" ] && prompt_has_tty 2>/dev/null; then
    warn "即将执行卸载（services=$STOP_SERVICES packages=$REMOVE_PACKAGES config=$REMOVE_CONFIG app-data=$REMOVE_APP_DATA dify=$REMOVE_DIFY db-data=$REMOVE_DB_DATA runtime=$REMOVE_RUNTIME install-dir=$REMOVE_INSTALL_DIR）"
    if ! prompt_yes_no "确认继续" "n"; then
      info "已取消"
      exit 0
    fi
  elif [ "${AICODEAUDIT_NONINTERACTIVE:-}" != "1" ]; then
    err "非交互环境请设置 AICODEAUDIT_NONINTERACTIVE=1 或使用 -h 查看选项"
    exit 1
  fi
fi

info "停止裸机服务..."
sh "$INSTALL_DIR/stop-native.sh" 2>/dev/null || true

NGINX_CONF="/etc/nginx/conf.d/aicodeaudit.conf"
if [ -f "$NGINX_CONF" ]; then
  run_privileged rm -f "$NGINX_CONF" 2>/dev/null || true
  run_privileged systemctl reload nginx 2>/dev/null || true
  info "已移除 nginx 配置: $NGINX_CONF"
fi

rm -rf "$INSTALL_DIR/.pids" "$INSTALL_DIR/.logs" 2>/dev/null || true
rm -f "$INSTALL_DIR/.install-status" "$INSTALL_DIR/.install-ai-enabled" 2>/dev/null || true
info "已清理 install/native/.pids .logs .install-status"

if [ "$REMOVE_CONFIG" = "1" ]; then
  _local="$(config_local_file)"
  rm -f "$_local" \
    "$INSTALL_DIR/.mysql-install.env" \
    "$INSTALL_DIR/.neo4j-install.env" \
    "$INSTALL_DIR/.dify-install.env" \
    "$INSTALL_DIR/.dify-plugin-daemon.env" \
    "$INSTALL_DIR/.dify-sandbox.env" \
    "$INSTALL_DIR/install-credentials.env" 2>/dev/null || true
  info "已删除本地配置与安装凭据文件"
fi

if [ "$REMOVE_APP_DATA" = "1" ]; then
  for _dir in "$ROOT_DIR/uploads" "$ROOT_DIR/backend/uploads" "$ROOT_DIR/logs" "$ROOT_DIR/backend/logs" /var/www/aicodeaudit; do
    if [ -d "$_dir" ]; then
      safe_rm_path "$_dir"
      info "已删除 $_dir"
    fi
  done
fi

if [ "$REMOVE_DIFY" = "1" ]; then
  _dify_dir="$ROOT_DIR/dify"
  if [ -f "$INSTALL_DIR/.dify-install.env" ]; then
    . "$INSTALL_DIR/.dify-install.env"
    case "${DIFY_INSTALL_DIR:-dify}" in
      /*) _dify_dir="$DIFY_INSTALL_DIR" ;;
      *) _dify_dir="$ROOT_DIR/${DIFY_INSTALL_DIR:-dify}" ;;
    esac
  fi
  if [ -d "$_dify_dir" ]; then
    unmount_sandbox_rootfs "$_dify_dir/sandbox/rootfs"
    rm -rf "$_dify_dir"
    info "已删除 Dify 目录: $_dify_dir"
  fi
fi

if [ "$STOP_SERVICES" = "1" ]; then
  stop_system_services
fi

if [ "$REMOVE_DB_DATA" = "1" ]; then
  remove_database_data
fi

if [ "$REMOVE_RUNTIME" = "1" ]; then
  remove_runtime_artifacts
fi

if [ "$REMOVE_PACKAGES" = "1" ]; then
  remove_system_packages
fi

if [ "$REMOVE_INSTALL_DIR" = "1" ]; then
  remove_install_directory
fi

info "卸载完成。"
if [ "$STOP_SERVICES" != "1" ] && [ "$REMOVE_PACKAGES" != "1" ]; then
  info "系统数据库服务仍保留；完全移除请: sh install/native/uninstall.sh --stack"
fi
