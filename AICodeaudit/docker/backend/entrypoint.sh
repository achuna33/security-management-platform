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

# ── JVM 内存基线参数 ─────────────────────────────────────────
# JAVA_BASE_OPTS：内存卫生参数，与堆大小无关，可被 JAVA_OPTS 覆盖（后者在命令行更靠后）。
#   G1PeriodicGCInterval  空闲期触发周期性 GC，把不再使用的堆归还给 OS。
#                         G1 默认只在分配压力下回收，扫描一次冲高后 RSS 会长期停在高位——
#                         这是「容器内存占用居高不下」最直接的原因。
#   MaxMetaspaceSize      封住类元数据无限增长（本项目类文件上万，Metaspace 会持续爬升）。
#   MaxDirectMemorySize   封住堆外直接内存。
#   HeapDumpOnOutOfMemoryError  OOM 时留下现场，便于定位。
# G1PeriodicGCInterval is not recognized by JDK 8 (backend runtime is Temurin 8).
if [ -z "${JAVA_BASE_OPTS:-}" ]; then
  if java -version 2>&1 | grep -q 'version "1\.8'; then
    JAVA_BASE_OPTS="-XX:+UseG1GC -XX:MaxGCPauseMillis=200 -XX:+ParallelRefProcEnabled -XX:MaxMetaspaceSize=384m -XX:MaxDirectMemorySize=256m -XX:+HeapDumpOnOutOfMemoryError -XX:HeapDumpPath=/app/logs/"
  else
    JAVA_BASE_OPTS="-XX:+UseG1GC -XX:MaxGCPauseMillis=200 -XX:+ParallelRefProcEnabled -XX:G1PeriodicGCInterval=60000 -XX:MaxMetaspaceSize=384m -XX:MaxDirectMemorySize=256m -XX:+HeapDumpOnOutOfMemoryError -XX:HeapDumpPath=/app/logs/"
  fi
fi

# JAVA_OPTS：堆大小。
# 仅当探测到「容器确实设置了内存 limit」时才用百分比自适应——这样调整 compose 的
# memory limit 后堆自动跟随，无需两处同步修改。
# 未设置 limit 时（如 standalone 编排、裸机部署）百分比会按宿主机总内存计算，
# 在大内存机器上会得到荒谬的巨大堆，因此回退到原有的固定默认值，行为与改造前一致。
detect_container_memory_limit() {
    # cgroup v2
    if [ -r /sys/fs/cgroup/memory.max ]; then
        value=$(cat /sys/fs/cgroup/memory.max 2>/dev/null)
        [ "$value" = "max" ] && return 1
        echo "$value"
        return 0
    fi
    # cgroup v1
    if [ -r /sys/fs/cgroup/memory/memory.limit_in_bytes ]; then
        value=$(cat /sys/fs/cgroup/memory/memory.limit_in_bytes 2>/dev/null)
        # 未设限时该文件为一个接近 2^63 的哨兵值，用 64GiB 作为判定阈值
        [ -z "$value" ] && return 1
        [ "$value" -gt 68719476736 ] 2>/dev/null && return 1
        echo "$value"
        return 0
    fi
    return 1
}

if [ -z "${JAVA_OPTS}" ]; then
    if MEM_LIMIT=$(detect_container_memory_limit); then
        # JDK 8 的 RAMPercentage 系列均不可用（实测 8u502 全部 Improperly specified
        # 直接拒绝起服），按上限的 70% 在 shell 内换算固定 Xmx（128M 对齐，下限 512m）。
        if java -version 2>&1 | grep -q 'version "1\.8'; then
            XMX_MB=$(( MEM_LIMIT * 70 / 100 / 1048576 ))
            [ "$XMX_MB" -lt 512 ] && XMX_MB=512
            XMX_MB=$(( XMX_MB / 128 * 128 ))
            JAVA_OPTS="-Xms256m -Xmx${XMX_MB}m"
        else
            JAVA_OPTS="-XX:InitialRAMPercentage=25 -XX:MaxRAMPercentage=70"
        fi
        echo "[entrypoint] 检测到容器内存上限 ${MEM_LIMIT} 字节，堆按百分比自适应"
    else
        JAVA_OPTS="-Xms512m -Xmx2g"
        echo "[entrypoint] 未检测到容器内存上限，沿用固定堆默认值"
    fi
fi

echo "[entrypoint] JVM opts: ${JAVA_BASE_OPTS} ${JAVA_OPTS}"
exec gosu appuser java ${JAVA_BASE_OPTS} ${JAVA_OPTS} -jar /app/app.jar
