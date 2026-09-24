#!/bin/bash
set -eu
PKG="${PKG:-security-platform-docker-20260923}"
INSTALL_ROOT="${INSTALL_ROOT:-/opt/aicodeaudit-docker}"
ARCHIVE="/root/${PKG}.tar.gz"
NATIVE_CRED="/root/aicodeaudit-offline-test/AICodeaudit/install/native/install-credentials.env"
LOG="/root/docker-deploy.log"

exec >>"$LOG" 2>&1
echo "=== remote-docker-install $(date) ==="

[ -f "$ARCHIVE" ] || { echo "missing $ARCHIVE"; exit 1; }

systemctl stop vuln-ops.service 2>/dev/null || true
pkill -f code-audit-backend.jar 2>/dev/null || true
pkill -f vulnerability-management-platform.jar 2>/dev/null || true

rm -rf "$INSTALL_ROOT"
mkdir -p "$INSTALL_ROOT"
tar xzf "$ARCHIVE" -C "$INSTALL_ROOT" --strip-components=1
chmod +x "$INSTALL_ROOT"/*.sh "$INSTALL_ROOT/AICodeaudit"/*.sh 2>/dev/null || true

AIC="$INSTALL_ROOT/AICodeaudit"
cp "$AIC/.env.example" "$AIC/.env"

if [ -f "$NATIVE_CRED" ]; then
  # shellcheck disable=SC1090
  . "$NATIVE_CRED"
fi

sed -i "s|^MYSQL_ROOT_PASSWORD=.*|MYSQL_ROOT_PASSWORD=${MYSQL_PASSWORD:-change_this_password}|" "$AIC/.env"
sed -i "s|^NEO4J_PASSWORD=.*|NEO4J_PASSWORD=${NEO4J_PASSWORD:-changeme}|" "$AIC/.env"
if grep -q '^COMPOSE_MODE=' "$AIC/.env"; then
  sed -i 's|^COMPOSE_MODE=.*|COMPOSE_MODE=standalone|' "$AIC/.env"
else
  echo 'COMPOSE_MODE=standalone' >>"$AIC/.env"
fi
sed -i 's|^ADMIN_INITIAL_PASSWORD=.*|ADMIN_INITIAL_PASSWORD=123456|' "$AIC/.env"
JWT="$(openssl rand -hex 32)"
sed -i "s|^JWT_SECRET=.*|JWT_SECRET=${JWT}|" "$AIC/.env"
SYNC="$(openssl rand -hex 32)"
sed -i "s|^INTEGRATION_SYNC_TOKEN=.*|INTEGRATION_SYNC_TOKEN=${SYNC}|" "$AIC/.env"
BOOT="$(openssl rand -hex 16)"
sed -i "s|^LICENSE_BOOTSTRAP_SECRET=.*|LICENSE_BOOTSTRAP_SECRET=${BOOT}|" "$AIC/.env"

df -h /
cd "$AIC"
chmod +x install/docker/*.sh
./install.sh --standalone

echo "=== finished $(date) ==="
curl -s -o /dev/null -w "8081=%{http_code} api=%{http_code}\n" http://127.0.0.1:8081/ http://127.0.0.1:8081/api/license/status || true
docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
