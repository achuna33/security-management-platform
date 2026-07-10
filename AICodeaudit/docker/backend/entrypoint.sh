#!/bin/sh
set -e

# Sync docker socket GID so appuser can call docker commands.
# On Linux the socket GID is typically 999 (docker group).
# On Docker Desktop (macOS/Windows) the socket is owned by root (GID 0),
# so we add appuser to the root group as a fallback.
if [ -S /var/run/docker.sock ]; then
    SOCK_GID=$(stat -c '%g' /var/run/docker.sock)
    if [ "$SOCK_GID" != "0" ]; then
        getent group "$SOCK_GID" >/dev/null 2>&1 \
            || groupadd -g "$SOCK_GID" dockersocket 2>/dev/null || true
        DOCKER_GROUP=$(getent group "$SOCK_GID" | cut -d: -f1)
        usermod -aG "$DOCKER_GROUP" appuser 2>/dev/null || true
    else
        usermod -aG root appuser 2>/dev/null || true
    fi
fi

wait_for() {
    host="$1"
    port="$2"
    name="$3"
    echo "Waiting for ${name} (${host}:${port})..."
    until nc -z "$host" "$port" 2>/dev/null; do
        sleep 2
    done
    echo "${name} is ready."
}

wait_for "${MYSQL_HOST:-mysql}" "${MYSQL_PORT:-3306}" "MySQL"
wait_for "${NEO4J_HOST:-neo4j}" "${NEO4J_PORT:-7687}" "Neo4j"

mkdir -p "${UPLOAD_FILE_PATH:-/app/uploads}"
mkdir -p /app/logs
chown appuser:appuser "${UPLOAD_FILE_PATH:-/app/uploads}" /app/logs

exec gosu appuser java ${JAVA_OPTS:--Xms512m -Xmx2g} -jar /app/app.jar
