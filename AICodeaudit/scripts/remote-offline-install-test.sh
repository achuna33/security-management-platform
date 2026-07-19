#!/bin/sh
# 在目标 Rocky/Alinux 服务器上：清理旧环境 → 准备离线包 → 校验 → 完全离线安装
# 用法（在 AICodeaudit 解压目录内）:
#   AICODEAUDIT_NONINTERACTIVE=1 sh scripts/remote-offline-install-test.sh
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
INSTALL_DIR="$ROOT/install/native"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

info "AICodeaudit 完全离线安装测试"
info "根目录: $ROOT"

runtime_tag() {
  _id="$(awk -F= '$1=="ID"{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null || true)"
  _ver="$(awk -F= '$1=="VERSION_ID"{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null || true)"
  _major="$(printf '%s\n' "$_ver" | awk -F. 'NF { print $1; exit }')"
  if [ -n "$_id" ] && [ -n "$_major" ]; then
    printf '%s\n' "${_id}${_major}"
    return 0
  fi
  printf '%s\n' "el9"
}

RUNTIME_TAG="$(runtime_tag)"
RUNTIME_RPM_DIR="$ROOT/third-party/runtime-${RUNTIME_TAG}/rpms"
MYSQL_RPM_DIR="$ROOT/third-party/mysql-${RUNTIME_TAG}/runtime-rpms"

# 1. 停止 Docker 版（若存在）
if command -v docker >/dev/null 2>&1; then
  for _dc in "$ROOT/docker-compose.yml" "$ROOT/../docker-compose.yml" /root/aicodeaudit/docker-compose.yml; do
    if [ -f "$_dc" ]; then
      info "停止 Docker 栈: $_dc"
      docker compose -f "$_dc" down 2>/dev/null || docker-compose -f "$_dc" down 2>/dev/null || true
    fi
  done
  docker stop aicodeaudit-frontend-1 aicodeaudit-backend-1 aicodeaudit-neo4j-1 aicodeaudit-mysql-1 2>/dev/null || true
  docker rm aicodeaudit-frontend-1 aicodeaudit-backend-1 aicodeaudit-neo4j-1 aicodeaudit-mysql-1 2>/dev/null || true
fi

# 2. 清理旧裸机安装
if [ -f "$INSTALL_DIR/uninstall.sh" ]; then
  info "清理旧裸机安装..."
  AICODEAUDIT_NONINTERACTIVE=1 sh "$INSTALL_DIR/uninstall.sh" --all --stack 2>/dev/null || true
fi
rm -rf /opt/neo4j /opt/weaviate /opt/java/jdk-21 2>/dev/null || true

# 3. 汇集离线包到 install.sh 同级
info "汇集离线压缩包到 $ROOT ..."
for _parent in "$ROOT/.." "$ROOT"; do
  for _f in "$_parent"/*.tar.gz "$_parent"/*.tar; do
    [ -f "$_f" ] || continue
    case "$_f" in
      */AICodeaudit.tar.gz) continue ;;
      *.sha256) continue ;;
    esac
    _base="$(basename "$_f")"
    if [ ! -f "$ROOT/$_base" ]; then
      info "  链接 $_base"
      ln -sf "$_f" "$ROOT/$_base" 2>/dev/null || cp "$_f" "$ROOT/$_base"
    fi
  done
done

# 4. 构建 runtime RPM（本机 dnf download，适配当前 RHEL 系发行版）
if [ ! -d "$RUNTIME_RPM_DIR" ]; then
  _rpm_dir="$RUNTIME_RPM_DIR"
  mkdir -p "$_rpm_dir"
  if command -v dnf >/dev/null 2>&1; then
    info "下载 runtime RPM 到 $_rpm_dir ..."
    dnf install -y dnf-plugins-core 2>/dev/null || true
    (cd "$_rpm_dir" && dnf download --resolve --destdir=. \
      java-1.8.0-openjdk-headless \
      java-21-openjdk-headless \
      curl git nginx \
      python3 python3-pip python3.11 python3.11-pip \
      gcc python3.11-devel gmp-devel mpfr-devel libmpc-devel \
      postgresql-server postgresql-contrib redis \
      nodejs npm \
      2>/dev/null) || warn "部分 RPM 下载失败"
  fi
  if ls "$_rpm_dir"/*.rpm >/dev/null 2>&1; then
    touch "$ROOT/.offline-install"
    info "runtime RPM: $(ls "$_rpm_dir"/*.rpm | wc -l) 个"
  fi
fi

# 4.1 构建 MySQL 离线 RPM（使用目标机发行版自带 mysql-server）
if [ ! -d "$MYSQL_RPM_DIR" ]; then
  mkdir -p "$MYSQL_RPM_DIR"
  if command -v dnf >/dev/null 2>&1; then
    info "下载 MySQL RPM 到 $MYSQL_RPM_DIR ..."
    (cd "$MYSQL_RPM_DIR" && dnf download --resolve --destdir=. mysql-server 2>/dev/null) \
      || warn "MySQL RPM 下载失败"
  fi
  if ls "$MYSQL_RPM_DIR"/*.rpm >/dev/null 2>&1; then
    info "MySQL RPM: $(ls "$MYSQL_RPM_DIR"/*.rpm | wc -l) 个"
  fi
fi

# 5. 预构建 Dify 依赖（需网络，仅构建阶段）
_ver="$(grep '^DIFY_VERSION=' "$ROOT/config/env.example" 2>/dev/null | tail -1 | sed 's/^DIFY_VERSION=//' | tr -d '\r' || echo 1.11.4)"
_dify_tar="$ROOT/dify-offline-${_ver}.tar.gz"
if [ -f "$_dify_tar" ] && ! tar -tzf "$_dify_tar" 2>/dev/null | grep -q 'aicodeaudit-dify-deps-ready'; then
  info "预构建 Dify 依赖（BUILD_OFFLINE_DEPS=1，需短暂联网）..."
  if [ -f "$ROOT/scripts/pack-dify-offline.sh" ]; then
    FORCE_REPACK=1 BUILD_OFFLINE_DEPS=1 sh "$ROOT/scripts/pack-dify-offline.sh" || err "Dify 预构建失败"
    ln -sf "$ROOT/third-party/dify-offline-${_ver}.tar.gz" "$ROOT/dify-offline-${_ver}.tar.gz" 2>/dev/null || true
  else
    err "缺少 scripts/pack-dify-offline.sh"
    exit 1
  fi
fi

# 6. 下载 uv / weaviate（若缺失）
if [ ! -x "$ROOT/tools/uv/uv" ] && [ ! -x "$ROOT/third-party/tools/uv/uv" ]; then
  mkdir -p "$ROOT/tools/uv"
  if command -v curl >/dev/null 2>&1; then
    info "下载 uv 二进制..."
    curl -fsSL "https://github.com/astral-sh/uv/releases/download/0.6.14/uv-x86_64-unknown-linux-gnu.tar.gz" \
      | tar -xzf - -C /tmp && cp /tmp/uv-x86_64-unknown-linux-gnu/uv "$ROOT/tools/uv/uv" && chmod +x "$ROOT/tools/uv/uv" || true
  fi
fi
if [ ! -x "$ROOT/weaviate/weaviate" ] && [ ! -x "$ROOT/third-party/weaviate/weaviate" ]; then
  mkdir -p "$ROOT/weaviate"
  if command -v curl >/dev/null 2>&1; then
    info "下载 Weaviate 二进制..."
    curl -fsSL "https://github.com/weaviate/weaviate/releases/download/v1.27.0/weaviate-v1.27.0-linux-amd64" \
      -o "$ROOT/weaviate/weaviate" && chmod +x "$ROOT/weaviate/weaviate" || true
  fi
fi

# 7. 校验
info "校验离线资源..."
export AICODEAUDIT_OFFLINE=1
if ! sh "$ROOT/scripts/verify-offline-bundle.sh"; then
  err "离线资源校验失败"
  exit 1
fi

# 8. 断网安装测试
info "开始完全离线安装（临时禁用外网路由）..."
_gateway="$(ip route | awk '/default/ {print $3; exit}')"
_iface="$(ip route | awk '/default/ {print $5; exit}')"
_restore_net() {
  if [ -n "${_gateway:-}" ] && [ -n "${_iface:-}" ]; then
    ip route add default via "$_gateway" dev "$_iface" 2>/dev/null || true
  fi
}
trap _restore_net EXIT
if [ -n "${_gateway:-}" ] && [ -n "${_iface:-}" ]; then
  ip route del default via "$_gateway" dev "$_iface" 2>/dev/null || true
  info "已临时移除默认路由（验证无外网安装）"
fi

export AICODEAUDIT_NONINTERACTIVE=1
export AICODEAUDIT_OFFLINE=1
if sh "$ROOT/install.sh"; then
  info "========== 完全离线安装成功 =========="
  sh "$INSTALL_DIR/status-native.sh" 2>/dev/null || true
  exit 0
fi

err "========== 完全离线安装失败 =========="
exit 1
