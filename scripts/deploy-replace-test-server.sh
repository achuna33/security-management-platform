#!/bin/sh
# 将安全综合管理平台（AICodeaudit + 漏洞运营）部署到测试机并替换旧版本
# 用法:
#   DEPLOY_SSH_PASSWORD='***' sh scripts/deploy-replace-test-server.sh
#   DEPLOY_SSH_PASSWORD='***' sh scripts/deploy-replace-test-server.sh --inspect-only
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
HOST="${DEPLOY_HOST:-123.57.172.184}"
USER="${DEPLOY_USER:-root}"
VERSION="${RELEASE_VERSION:-20260923}"
PKG="security-platform-docker-${VERSION}"
ARCHIVE="$ROOT_DIR/dist/${PKG}.tar.gz"
REMOTE_DIR="/opt/aicodeaudit"
INSPECT_ONLY=0

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

for arg in "$@"; do
  case "$arg" in
    --inspect-only) INSPECT_ONLY=1 ;;
    *) err "未知参数: $arg"; exit 1 ;;
  esac
done

[ -n "${DEPLOY_SSH_PASSWORD:-}" ] || {
  err "请设置 DEPLOY_SSH_PASSWORD 环境变量"
  exit 1
}
command -v expect >/dev/null 2>&1 || { err "需要 expect"; exit 1; }

ssh_run() {
  DEPLOY_SSH_PASSWORD="$DEPLOY_SSH_PASSWORD" \
    expect "$SCRIPT_DIR/deploy-to-test-server.exp" "$1"
}

scp_upload() {
  local src="$1" dest="$2"
  DEPLOY_SSH_PASSWORD="$DEPLOY_SSH_PASSWORD" expect <<EOF
set timeout 3600
spawn scp -o StrictHostKeyChecking=accept-new "$src" ${USER}@${HOST}:$dest
expect "password:" { send "$env(DEPLOY_SSH_PASSWORD)\r" }
expect eof
EOF
}

if [ "$INSPECT_ONLY" = "1" ]; then
  info "探测 $HOST ..."
  ssh_run "bash -lc 'echo === OS ===; uname -a; cat /etc/os-release 2>/dev/null | head -4; echo === DISK ===; df -h / | tail -1; echo === DOCKER ===; docker ps -a --format \"table {{.Names}}\\t{{.Status}}\\t{{.Ports}}\" 2>/dev/null || echo no-docker; echo === DIRS ===; ls -la /opt/aicodeaudit /opt/security-platform /root/aicodeaudit 2>/dev/null; echo === PORTS ===; ss -ltnp | egrep \":8081|:8082|:8881\" || true'"
  exit 0
fi

[ -f "$ARCHIVE" ] || {
  err "未找到发布包: $ARCHIVE"
  err "请先执行: RELEASE_VERSION=$VERSION sh scripts/pack-production-release.sh"
  exit 1
}

info "上传 $ARCHIVE -> $HOST:/root/${PKG}.tar.gz ..."
scp_upload "$ARCHIVE" "/root/${PKG}.tar.gz"

info "在服务器上替换旧版本并安装 ..."
ssh_run "bash -lc '
set -eu
PKG=\"$PKG\"
REMOTE_DIR=\"$REMOTE_DIR\"
ARCHIVE=\"/root/\${PKG}.tar.gz\"
BACKUP=\"/root/backup-\$(date +%Y%m%d%H%M%S)\"

echo \"[remote] 备份旧安装...\"
mkdir -p \"\$BACKUP\"
for d in /opt/aicodeaudit \"\$REMOTE_DIR\" /root/aicodeaudit; do
  [ -d \"\$d\" ] && cp -a \"\$d/.env\" \"\$BACKUP/\" 2>/dev/null || true
done

echo \"[remote] 停止旧 Docker 栈...\"
if [ -d /opt/aicodeaudit ] && [ -f /opt/aicodeaudit/docker-compose.standalone.yml ]; then
  cd /opt/aicodeaudit
  docker compose -f docker-compose.standalone.yml down 2>/dev/null || true
fi
if [ -d \"\$REMOTE_DIR/AICodeaudit\" ]; then
  cd \"\$REMOTE_DIR/AICodeaudit\"
  ./stop.sh 2>/dev/null || docker compose -f docker-compose.standalone.yml down 2>/dev/null || true
fi

STAGING=\"/root/\${PKG}\"
rm -rf \"\$STAGING\"
mkdir -p \"\$STAGING\"
tar xzf \"\$ARCHIVE\" -C \"\$STAGING\"

echo \"[remote] 同步新版本到 \$REMOTE_DIR（保留 .env 与 Docker 数据卷）...\"
mkdir -p \"\$REMOTE_DIR\"
# 备份 .env
[ -f \"\$REMOTE_DIR/AICodeaudit/.env\" ] && cp -a \"\$REMOTE_DIR/AICodeaudit/.env\" \"\$BACKUP/aicodeaudit.env\"
# 覆盖应用与 compose（不删 volumes）
rsync -a --delete \
  --exclude '.env' \
  \"\$STAGING/AICodeaudit/\" \"\$REMOTE_DIR/AICodeaudit/\"
rsync -a --delete \
  \"\$STAGING/code-audit-report-system/\" \"\$REMOTE_DIR/code-audit-report-system/\"
cp -f \"\$STAGING/install.sh\" \"\$STAGING/start.sh\" \"\$STAGING/stop.sh\" \"\$STAGING/status.sh\" \"\$REMOTE_DIR/\" 2>/dev/null || true

if [ -f \"\$BACKUP/aicodeaudit.env\" ]; then
  cp -a \"\$BACKUP/aicodeaudit.env\" \"\$REMOTE_DIR/AICodeaudit/.env\"
  echo \"[remote] 已恢复旧 .env\"
fi

chmod +x \"\$REMOTE_DIR\"/install.sh \"\$REMOTE_DIR\"/start.sh \"\$REMOTE_DIR\"/stop.sh \"\$REMOTE_DIR\"/status.sh 2>/dev/null || true
chmod +x \"\$REMOTE_DIR/AICodeaudit\"/install.sh \"\$REMOTE_DIR/AICodeaudit\"/start.sh \
  \"\$REMOTE_DIR/AICodeaudit\"/stop.sh \"\$REMOTE_DIR/AICodeaudit\"/status.sh 2>/dev/null || true

cd \"\$REMOTE_DIR/AICodeaudit\"
if [ -f .env ]; then
  echo \"[remote] 重建镜像并启动（保留 MySQL/Neo4j 数据卷）...\"
  ./start.sh --build
else
  echo \"[remote] 无 .env，执行首次安装...\"
  cd \"\$REMOTE_DIR\"
  ./install.sh
fi

echo \"[remote] 等待服务就绪...\"
sleep 90
cd \"\$REMOTE_DIR/AICodeaudit\"
./status.sh 2>/dev/null || ../status.sh 2>/dev/null || true
curl -s -o /dev/null -w \"main HTTP %{http_code}\\n\" http://127.0.0.1:8081/ || true
curl -s -o /dev/null -w \"vuln-ops HTTP %{http_code}\\n\" http://127.0.0.1:8081/vuln-ops/dashboard || true
echo \"[remote] 备份目录: \$BACKUP\"
echo \"[remote] 安装目录: \$REMOTE_DIR\"
'"

info "部署完成。访问: http://${HOST}:8081/"
