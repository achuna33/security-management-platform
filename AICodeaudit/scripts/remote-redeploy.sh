#!/bin/sh
set -eu
cp -f /root/code-audit-backend-2026.10-SNAPSHOT.jar /opt/aicodeaudit/artifacts/backend/code-audit-backend.jar
rm -rf /opt/aicodeaudit/artifacts/frontend/*
tar xzf /root/frontend-dist.tar.gz -C /opt/aicodeaudit/artifacts/frontend
cd /opt/aicodeaudit
docker compose -f docker-compose.standalone.yml build --no-cache backend frontend
docker compose -f docker-compose.standalone.yml up -d backend frontend
sleep 90
docker compose -f docker-compose.standalone.yml ps backend frontend
curl -s -o /dev/null -w 'HTTP %{http_code}\n' http://127.0.0.1:8081/
curl -s http://127.0.0.1:8081/api/license/status
