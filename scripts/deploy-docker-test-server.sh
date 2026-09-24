#!/bin/sh
# Docker 部署安全综合管理平台到测试机（Docker 需已安装）
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
HOST="${DEPLOY_HOST:-123.57.172.184}"
USER="${DEPLOY_USER:-root}"
VERSION="${RELEASE_VERSION:-20260923}"
PKG="security-platform-docker-${VERSION}"
ARCHIVE="$ROOT_DIR/dist/${PKG}.tar.gz"
REMOTE="/opt/security-platform"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

[ -n "${DEPLOY_SSH_PASSWORD:-}" ] || { err "请设置 DEPLOY_SSH_PASSWORD"; exit 1; }

scp_upload() {
  DEPLOY_SSH_PASSWORD="$DEPLOY_SSH_PASSWORD" \
    expect "$SCRIPT_DIR/deploy-scp.exp" "$1" "${USER}@${HOST}:$2"
}

ssh_run() {
  DEPLOY_SSH_PASSWORD="$DEPLOY_SSH_PASSWORD" \
    expect "$SCRIPT_DIR/deploy-to-test-server.exp" "$1"
}

# 同步 worker 源码补丁（发布包不含完整可编译树时）
sync_worker_sources() {
  info "同步 worker 源码补丁..."
  tar czf /tmp/aic-workers-patch.tgz \
    -C "$ROOT_DIR/AICodeaudit" \
    security-agent-reviewer/src/main/java/com/codeaudit/reviewer/api/ReviewerConfigController.java \
    2>/dev/null || true
  scp_upload /tmp/aic-workers-patch.tgz "/root/aic-workers-patch.tgz"
  ssh_run "bash -lc 'cd /opt/security-platform/AICodeaudit && tar xzf /root/aic-workers-patch.tgz 2>/dev/null || true'"
}

if [ ! -f "$ARCHIVE" ]; then
  info "打包 Docker 发布包..."
  SKIP_BUILD=1 RELEASE_VERSION="$VERSION" sh "$ROOT_DIR/scripts/pack-production-release.sh"
fi

info "检查 Docker..."
ssh_run "bash -lc 'docker --version && docker compose version && systemctl is-active docker'"

info "上传发布包..."
scp_upload "$ARCHIVE" "/root/${PKG}.tar.gz"

info "解压并启动..."
ssh_run "bash -lc '
set -eu
VERSION=\"$VERSION\"
REMOTE=\"$REMOTE\"
ARCHIVE=\"/root/security-platform-docker-\${VERSION}.tar.gz\"
# 停裸机服务，释放 8081
systemctl stop nginx vuln-ops mysqld neo4j 2>/dev/null || true
pkill -f code-audit-backend.jar 2>/dev/null || true
rm -rf \"\$REMOTE\"
mkdir -p \"\$REMOTE\"
tar xzf \"\$ARCHIVE\" -C \"\$REMOTE\" --strip-components=1
chmod +x \"\$REMOTE\"/*.sh \"\$REMOTE/AICodeaudit\"/*.sh 2>/dev/null || true
cd \"\$REMOTE\"
if [ ! -f AICodeaudit/.env ]; then
  ./install.sh
else
  ./start.sh --build
fi
./status.sh
curl -s -o /dev/null -w \"8081=%{http_code} api=%{http_code}\n\" http://127.0.0.1:8081/ http://127.0.0.1:8081/api/license/status
'"

sync_worker_sources

info "重新构建并启动（含 reviewer 补丁）..."
ssh_run "bash -lc 'cd /opt/security-platform && ./start.sh --build && ./status.sh'"

info "完成: http://${HOST}:8081/"
