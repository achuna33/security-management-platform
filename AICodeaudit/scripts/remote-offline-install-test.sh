#!/bin/sh
# 目标机严格离线验收：禁用 RPM 源、空 installroot 验证依赖闭包、清理旧栈并安装。
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INSTALL_DIR="$ROOT/install/native"
cd "$ROOT"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

runtime_tag() {
  _id="$(awk -F= '$1=="ID"{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null || true)"
  _ver="$(awk -F= '$1=="VERSION_ID"{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null || true)"
  _major="$(printf '%s\n' "$_ver" | awk -F. 'NF { print $1; exit }')"
  [ -n "$_id" ] && [ -n "$_major" ] && printf '%s\n' "${_id}${_major}"
}

normalize_arch() {
  case "$(uname -m 2>/dev/null || true)" in
    x86_64|amd64) printf '%s\n' x86_64 ;;
    aarch64|arm64) printf '%s\n' aarch64 ;;
    *) uname -m ;;
  esac
}

RUNTIME_TAG="$(runtime_tag)"
ARCH="$(normalize_arch)"
RUNTIME_RPMS="$ROOT/third-party/runtime-${RUNTIME_TAG}-${ARCH}/rpms"
MYSQL_RPMS="$ROOT/third-party/mysql-${RUNTIME_TAG}-${ARCH}/runtime-rpms"
SQUID_RPMS="$ROOT/third-party/squid/${ARCH}"
INSTALLROOT="${OFFLINE_INSTALLROOT:-/var/tmp/aicodeaudit-offline-installroot}"

[ "$(id -u)" -eq 0 ] || {
  err "请使用 root 执行"
  exit 1
}

info "目标: runtime=${RUNTIME_TAG} arch=${ARCH}"
export AICODEAUDIT_OFFLINE=1
export AICODEAUDIT_NONINTERACTIVE=1
export AICODEAUDIT_TARGET_RUNTIME_TAG="$RUNTIME_TAG"
export AICODEAUDIT_TARGET_ARCH="$ARCH"

info "校验完整离线资源..."
TARGET_PKG=dnf TARGET_ARCH="$ARCH" TARGET_RUNTIME_TAG="$RUNTIME_TAG" \
  sh "$ROOT/scripts/verify-offline-bundle.sh"
sh "$ROOT/scripts/audit-native-offline.sh"

for _repo in "$RUNTIME_RPMS" "$MYSQL_RPMS" "$SQUID_RPMS"; do
  [ -f "$_repo/repodata/repomd.xml" ] || {
    err "本地 RPM 仓库缺少 repodata: $_repo"
    exit 1
  }
done

if [ "${REMOVE_RPM_REPOS:-1}" = "1" ]; then
  REPO_BACKUP="/root/yum-repos-backup-$(date +%Y%m%d%H%M%S)"
  mkdir -p "$REPO_BACKUP"
  for _repo_dir in /etc/yum.repos.d /etc/dnf/repos.d; do
    [ -d "$_repo_dir" ] || continue
    find "$_repo_dir" -maxdepth 1 \( -type f -o -type l \) -name '*.repo' \
      -exec mv -t "$REPO_BACKUP" {} + 2>/dev/null || true
  done
  dnf clean all >/dev/null 2>&1 || true
  if find /etc/yum.repos.d /etc/dnf/repos.d -maxdepth 1 \
      \( -type f -o -type l \) -name '*.repo' -print -quit 2>/dev/null | grep -q .; then
    err "仍存在 RPM 源文件，拒绝继续"
    exit 1
  fi
  info "RPM 源已移至: $REPO_BACKUP"
fi

info "空 installroot 验证全部 RPM 依赖闭包..."
rm -rf "$INSTALLROOT"
mkdir -p "$INSTALLROOT"
dnf install -y --installroot="$INSTALLROOT" --releasever=8 \
  --allowerasing --disablerepo='*' \
  --repofrompath=aicodeaudit-runtime,"file://$RUNTIME_RPMS" \
  --repofrompath=aicodeaudit-mysql,"file://$MYSQL_RPMS" \
  --repofrompath=aicodeaudit-squid,"file://$SQUID_RPMS" \
  --setopt=aicodeaudit-runtime.gpgcheck=0 \
  --setopt=aicodeaudit-runtime.repo_gpgcheck=0 \
  --setopt=aicodeaudit-runtime.module_hotfixes=1 \
  --setopt=aicodeaudit-mysql.gpgcheck=0 \
  --setopt=aicodeaudit-mysql.repo_gpgcheck=0 \
  --setopt=aicodeaudit-mysql.module_hotfixes=1 \
  --setopt=aicodeaudit-squid.gpgcheck=0 \
  --setopt=aicodeaudit-squid.repo_gpgcheck=0 \
  --setopt=aicodeaudit-squid.module_hotfixes=1 \
  java-1.8.0-openjdk-headless java-11-openjdk-headless java-17-openjdk-headless \
  curl git nginx iproute nmap-ncat \
  python3 python3-pip python3.11 python3.11-pip \
  postgresql-server postgresql-contrib redis nodejs mysql-server squid
rm -rf "$INSTALLROOT"
info "RPM 空根事务通过"

if [ -f "$INSTALL_DIR/uninstall.sh" ]; then
  info "清理旧安装和依赖栈..."
  sh "$INSTALL_DIR/uninstall.sh" \
    --all --services --packages --db-data --runtime --yes || true
fi

info "开始严格离线安装..."
AICODEAUDIT_OFFLINE=1 AICODEAUDIT_NONINTERACTIVE=1 AICODEAUDIT_RETRY_MAX=1 \
  sh "$ROOT/install.sh"

info "验证服务..."
sh "$INSTALL_DIR/check-prereqs.sh"
sh "$INSTALL_DIR/status-native.sh"
CREDS="$INSTALL_DIR/install-credentials.env"
[ -s "$CREDS" ] || {
  err "缺少安装凭据文件: $CREDS"
  exit 1
}
for _key in MYSQL_PASSWORD NEO4J_PASSWORD DB_PASSWORD SECRET_KEY PLUGIN_DAEMON_KEY SANDBOX_API_KEY; do
  _value="$(awk -F= -v k="$_key" '$1==k {print $2; found=1} END { if (!found) exit 1 }' "$CREDS" 2>/dev/null || true)"
  [ -n "$_value" ] || {
    err "安装凭据缺失或为空: $_key"
    exit 1
  }
done
MYSQL_PASSWORD="$(awk -F= '$1=="MYSQL_PASSWORD" {print $2; exit}' "$CREDS")"
MYSQL_PWD="$MYSQL_PASSWORD" mysql -uroot -h127.0.0.1 -e 'SELECT 1' >/dev/null
NEO4J_PASSWORD="$(awk -F= '$1=="NEO4J_PASSWORD" {print $2; exit}' "$CREDS")"
if command -v cypher-shell >/dev/null 2>&1; then
  cypher-shell -a bolt://127.0.0.1:7687 -u neo4j -p "$NEO4J_PASSWORD" 'RETURN 1' >/dev/null
fi
curl -fsS --max-time 15 -o /dev/null http://127.0.0.1:8081/
curl -fsS --max-time 15 -o /dev/null http://127.0.0.1:3000/
info "完全离线安装验收通过"
