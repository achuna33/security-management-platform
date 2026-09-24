#!/bin/sh
# Docker Standalone 部署（AICodeaudit + 漏洞运营）
# 用法: DEPLOY_SSH_PASSWORD='***' sh scripts/deploy-docker-standalone.sh
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
HOST="${DEPLOY_HOST:-123.57.172.184}"
USER="${DEPLOY_USER:-root}"
VERSION="${RELEASE_VERSION:-20260923}"
PKG="security-platform-docker-${VERSION}"
ARCHIVE="$ROOT_DIR/dist/${PKG}.tar.gz"
REMOTE_INSTALL="/opt/security-platform"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

[ -n "${DEPLOY_SSH_PASSWORD:-}" ] || { err "请设置 DEPLOY_SSH_PASSWORD"; exit 1; }
[ -f "$ARCHIVE" ] || { err "缺少 $ARCHIVE"; exit 1; }

scp_upload() {
  DEPLOY_SSH_PASSWORD="$DEPLOY_SSH_PASSWORD" \
    expect "$SCRIPT_DIR/deploy-scp.exp" "$1" "${USER}@${HOST}:$2"
}

ssh_run() {
  DEPLOY_SSH_PASSWORD="$DEPLOY_SSH_PASSWORD" \
    expect "$SCRIPT_DIR/deploy-to-test-server.exp" "$1"
}

info "上传 Docker 安装包 (${PKG})..."
scp_upload "$ARCHIVE" "/root/${PKG}.tar.gz"

info "远程安装 Docker 版..."
ssh_run "bash -lc '
set -eu
PKG=\"$PKG\"
REMOTE=\"$REMOTE_INSTALL\"
ARCHIVE=\"/root/\${PKG}.tar.gz\"

echo \"[0] 磁盘清理...\"
df -h / | tail -1
rm -f /root/AICodeaudit-offline-alinux3-x86_64-20260721-r6.tar.gz 2>/dev/null || true
rm -f /root/aicodeaudit-app-update-*.tar.gz /root/vuln-ops-app-update-*.tar.gz 2>/dev/null || true
docker system prune -f 2>/dev/null || true
df -h / | tail -1

echo \"[1] 停止裸机服务（避免占端口/内存）...\"
systemctl stop nginx vuln-ops 2>/dev/null || true
if [ -x /root/aicodeaudit-offline-test/AICodeaudit/install/native/stop-native.sh ]; then
  bash /root/aicodeaudit-offline-test/AICodeaudit/install/native/stop-native.sh 2>/dev/null || true
fi
systemctl stop mysqld neo4j 2>/dev/null || true

echo \"[2] 解压 Docker 安装包...\"
rm -rf \"\$REMOTE\"
mkdir -p \"\$REMOTE\"
tar xzf \"\$ARCHIVE\" -C \"\$REMOTE\" --strip-components=1

echo \"[3] 执行 install.sh...\"
cd \"\$REMOTE/AICodeaudit\"
chmod +x ../install.sh ../start.sh ../stop.sh ../status.sh install.sh start.sh stop.sh status.sh 2>/dev/null || true
cd \"\$REMOTE\"
./install.sh 2>&1 | tee /root/docker-install-\${PKG}.log

echo \"[4] 复制 License（若存在）...\"
if [ -f /root/customer.lic ] && [ -d \"\$REMOTE/AICodeaudit/uploads\" ]; then
  cp -f /root/customer.lic \"\$REMOTE/AICodeaudit/uploads/customer.lic\" 2>/dev/null || true
fi

echo \"[5] 健康检查...\"
sleep 30
cd \"\$REMOTE\"
./status.sh 2>&1 || true
curl -s -o /dev/null -w \"8081=%{http_code} api=%{http_code} vuln=%{http_code}\n\" \
  http://127.0.0.1:8081/ \
  http://127.0.0.1:8081/api/license/status \
  http://127.0.0.1:8081/vuln-ops/dashboard || true
docker ps --format \"table {{.Names}}\\t{{.Status}}\\t{{.Ports}}\" | head -20
grep ADMIN_INITIAL_PASSWORD \"\$REMOTE/AICodeaudit/.env\" 2>/dev/null || true
'"

info "完成。访问: http://${HOST}:8081/"
