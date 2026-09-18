FROM maven:3.9-eclipse-temurin-8 AS build
WORKDIR /build
COPY backend-common backend-common
COPY backend-scan-orch backend-scan-orch
COPY backend backend
RUN mvn -B -q -f backend-common/pom.xml -DskipTests install \
 && mvn -B -q -f backend-scan-orch/pom.xml -DskipTests install \
 && mvn -B -q -f backend/pom.xml -DskipTests package

FROM eclipse-temurin:8-jre-jammy AS runtime
WORKDIR /app

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        git \
        ca-certificates \
        curl \
        netcat-openbsd \
        docker.io \
        gosu \
    && rm -rf /var/lib/apt/lists/*

# GID 999 matches the docker group on most Debian/Ubuntu hosts;
# entrypoint.sh will re-map to the actual socket GID at runtime.
RUN groupadd -g 999 dockersocket 2>/dev/null || true \
    && useradd -u 1001 -G dockersocket -m -s /bin/sh appuser

COPY --from=build /build/backend/target/code-audit-backend-*.jar /app/app.jar
COPY scripts/install-codeql.sh /app/scripts/install-codeql.sh
COPY docker/backend/entrypoint.sh /app/entrypoint.sh

RUN chmod +x /app/scripts/install-codeql.sh /app/entrypoint.sh \
    && mkdir -p /app/uploads /app/third-party /app/tools/codeql \
    && chown -R appuser:appuser /app

ENV SPRING_PROFILES_ACTIVE=docker \
    UPLOAD_FILE_PATH=/app/uploads/

EXPOSE 8082
# Entrypoint runs as root to fix docker-socket GID, then drops to appuser via gosu
ENTRYPOINT ["/app/entrypoint.sh"]
