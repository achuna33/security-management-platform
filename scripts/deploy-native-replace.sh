#!/bin/sh
# 裸机环境替换 AICodeaudit + 漏洞运营（保留数据与配置）
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
HOST="${DEPLOY_HOST:-123.57.172.184}"
USER="${DEPLOY_USER:-root}"
VERSION="${UPDATE_VERSION:-20260923}"
AIC_ARCHIVE="$ROOT_DIR/dist/aicodeaudit-app-update-${VERSION}.tar.gz"
VULN_ARCHIVE="$ROOT_DIR/dist/vuln-ops-app-update-${VERSION}.tar.gz"
AIC_INSTALL="/root/aicodeaudit-offline-test/AICodeaudit"
VULN_INSTALL="/opt/vuln-ops"
PUBLIC_FRONTEND="/var/www/aicodeaudit/frontend"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

[ -n "${DEPLOY_SSH_PASSWORD:-}" ] || { err "请设置 DEPLOY_SSH_PASSWORD"; exit 1; }
command -v expect >/dev/null 2>&1 || { err "需要 expect"; exit 1; }
[ -f "$AIC_ARCHIVE" ] || { err "缺少 $AIC_ARCHIVE"; exit 1; }
[ -f "$VULN_ARCHIVE" ] || { err "缺少 $VULN_ARCHIVE"; exit 1; }

scp_upload() {
  local src="$1" dest="$2"
  DEPLOY_SSH_PASSWORD="$DEPLOY_SSH_PASSWORD" \
    expect "$SCRIPT_DIR/deploy-scp.exp" "$src" "${USER}@${HOST}:$dest"
}

ssh_run() {
  DEPLOY_SSH_PASSWORD="$DEPLOY_SSH_PASSWORD" \
    expect "$SCRIPT_DIR/deploy-to-test-server.exp" "$1"
}

info "上传 AICodeaudit 更新包..."
scp_upload "$AIC_ARCHIVE" "/root/aicodeaudit-app-update-${VERSION}.tar.gz"
info "上传漏洞运营更新包..."
scp_upload "$VULN_ARCHIVE" "/root/vuln-ops-app-update-${VERSION}.tar.gz"

info "远程替换并重启..."
ssh_run "bash -lc '
set -eu
VERSION=\"$VERSION\"
AIC_INSTALL=\"$AIC_INSTALL\"
VULN_INSTALL=\"$VULN_INSTALL\"
PUBLIC_FRONTEND=\"$PUBLIC_FRONTEND\"
BACKUP=\"/root/deploy-backup-\$(date +%Y%m%d%H%M%S)\"
mkdir -p \"\$BACKUP\"

echo \"[1/4] 更新 AICodeaudit...\"
cd /root
rm -rf aicodeaudit-app-update-\${VERSION}
tar xzf aicodeaudit-app-update-\${VERSION}.tar.gz
cd \"\$AIC_INSTALL\"
bash /root/aicodeaudit-app-update-\${VERSION}/apply-update.sh /root/aicodeaudit-app-update-\${VERSION}

echo \"[1/4] 发布前端到 nginx 目录...\"
mkdir -p \"\$PUBLIC_FRONTEND\"
rm -rf \"\$PUBLIC_FRONTEND\"
mkdir -p \"\$PUBLIC_FRONTEND\"
cp -a \"\$AIC_INSTALL/frontend/.\" \"\$PUBLIC_FRONTEND/\"
nginx -t && systemctl reload nginx

echo \"[2/4] 更新漏洞运营...\"
cd /root
rm -rf vuln-ops-app-update-\${VERSION}
tar xzf vuln-ops-app-update-\${VERSION}.tar.gz
systemctl stop vuln-ops.service 2>/dev/null || true
cp -a \"\$VULN_INSTALL/app/vulnerability-management-platform.jar\" \"\$BACKUP/\" 2>/dev/null || true
if [ ! -f \"\$VULN_INSTALL/start.sh\" ] && [ -f /root/vuln-ops-app-update-\${VERSION}/apply-update.sh ]; then
  cat > \"\$VULN_INSTALL/start.sh\" <<'STARTEOF'
#!/bin/sh
systemctl restart vuln-ops.service
STARTEOF
  chmod +x \"\$VULN_INSTALL/start.sh\"
fi
cd \"\$VULN_INSTALL\"
bash /root/vuln-ops-app-update-\${VERSION}/apply-update.sh /root/vuln-ops-app-update-\${VERSION} || {
  echo \"apply-update 失败，手动替换...\"
  cp -f /root/vuln-ops-app-update-\${VERSION}/app/vulnerability-management-platform.jar \
    \"\$VULN_INSTALL/app/vulnerability-management-platform.jar\"
  rm -rf \"\$VULN_INSTALL/web\"
  mkdir -p \"\$VULN_INSTALL/web\"
  cp -a /root/vuln-ops-app-update-\${VERSION}/web/. \"\$VULN_INSTALL/web/\"
  systemctl restart vuln-ops.service
}

echo \"[3/4] 重启 AICodeaudit 后端...\"
cd \"\$AIC_INSTALL\"
if [ -x install/native/restart.sh ]; then
  bash install/native/restart.sh || bash install/native/start-native.sh
elif [ -x install/native/start-native.sh ]; then
  bash install/native/stop-native.sh 2>/dev/null || true
  bash install/native/start-native.sh
fi

echo \"[4/4] 健康检查...\"
sleep 20
curl -s -o /dev/null -w \"AICodeaudit / -> HTTP %{http_code}\\n\" http://127.0.0.1:8081/ || true
curl -s -o /dev/null -w \"AICodeaudit API -> HTTP %{http_code}\\n\" http://127.0.0.1:8081/api/license/status || true
curl -s -o /dev/null -w \"Vuln-ops -> HTTP %{http_code}\\n\" http://127.0.0.1:8083/ || true
ss -ltnp | egrep \":8081|:8082|:8083|:8881\" || true
echo \"备份: \$BACKUP\"
'"

info "部署完成: http://${HOST}:8081/"
