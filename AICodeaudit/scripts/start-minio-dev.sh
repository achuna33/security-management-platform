#!/usr/bin/env bash
# 独立拉起补码内容库用的 MinIO（不依赖完整 docker-compose / Dify）。
# 对齐 AICodeaudit/docker-compose.yml 的 minio 服务默认值。
set -euo pipefail

NAME="${MINIO_CONTAINER_NAME:-aicodeaudit-minio}"
VOLUME="${MINIO_VOLUME_NAME:-aicodeaudit_minio_data}"
ROOT_USER="${MINIO_ROOT_USER:-aicodeaudit}"
ROOT_PASSWORD="${MINIO_ROOT_PASSWORD:-aicodeaudit-minio-secret}"
BUCKET="${MINIO_BUCKET:-aicodeaudit-derived}"
API_PORT="${MINIO_API_PORT:-9000}"
CONSOLE_PORT="${MINIO_CONSOLE_PORT:-9001}"

echo "==> ensuring volume ${VOLUME}"
docker volume create "${VOLUME}" >/dev/null

if docker ps -a --format '{{.Names}}' | grep -qx "${NAME}"; then
  echo "==> removing existing container ${NAME}"
  docker rm -f "${NAME}" >/dev/null
fi

echo "==> starting ${NAME}"
docker run -d \
  --name "${NAME}" \
  --restart unless-stopped \
  -p "${API_PORT}:9000" \
  -p "${CONSOLE_PORT}:9001" \
  -e "MINIO_ROOT_USER=${ROOT_USER}" \
  -e "MINIO_ROOT_PASSWORD=${ROOT_PASSWORD}" \
  -v "${VOLUME}:/data" \
  minio/minio:latest server /data --console-address ":9001" >/dev/null

echo "==> waiting for health"
for i in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:${API_PORT}/minio/health/live" >/dev/null; then
    echo "    healthy after ${i}s"
    break
  fi
  if [[ "$i" -eq 30 ]]; then
    echo "MinIO health check timed out" >&2
    docker logs "${NAME}" >&2 || true
    exit 1
  fi
  sleep 1
done

echo "==> creating bucket ${BUCKET} (anonymous public for HttpObjectBlobStore)"
docker run --rm --network "container:${NAME}" \
  --entrypoint /bin/sh minio/mc:latest -c "
    set -e
    mc alias set local http://127.0.0.1:9000 '${ROOT_USER}' '${ROOT_PASSWORD}'
    mc mb -p local/${BUCKET}
    mc anonymous set public local/${BUCKET} 2>/dev/null \
      || mc anonymous set download local/${BUCKET}
    echo 'policy:'
    mc anonymous get local/${BUCKET} || true
    printf 'ok' | mc pipe local/${BUCKET}/_smoke.txt
    mc cat local/${BUCKET}/_smoke.txt
    mc rm -f local/${BUCKET}/_smoke.txt
  "

echo
echo "MinIO ready"
echo "  API:     http://localhost:${API_PORT}"
echo "  Console: http://localhost:${CONSOLE_PORT}"
echo "  User:    ${ROOT_USER}"
echo "  Bucket:  ${BUCKET}"
echo "  Backend: set ai.audit.code-store-blob-backend=object to use it"
docker ps --filter "name=${NAME}" --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
