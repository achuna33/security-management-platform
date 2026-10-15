FROM maven:3.9-eclipse-temurin-8 AS build
WORKDIR /build
COPY backend-common backend-common
COPY backend-scan-orch backend-scan-orch
COPY backend backend
# 构建健壮性（代理/弱网实测）：
# - --mount=type=cache /root/.m2：依赖缓存跨构建复用，弱网重试可增量推进；
# - aether.connector.http.retryHandler.count：代理偶发截断（Premature end of Content-Length）自动重试；
# - maven.test.skip：跳过测试编译（与 scripts/build-release.sh 同口径，避免本地未提交的测试改动阻断镜像构建）。
RUN --mount=type=cache,target=/root/.m2 \
    mvn -B -q -Daether.connector.http.retryHandler.count=8 -Daether.connector.request.retryHandler.count=8 \
        -f backend-common/pom.xml -Dmaven.test.skip=true install \
 && mvn -B -q -Daether.connector.http.retryHandler.count=8 \
        -f backend-scan-orch/pom.xml -Dmaven.test.skip=true install \
 && mvn -B -q -Daether.connector.http.retryHandler.count=8 \
        -f backend/pom.xml -Dmaven.test.skip=true package

FROM eclipse-temurin:17-jre-jammy AS runtime
WORKDIR /app

RUN apt-get -o Acquire::Retries=10 update \
    && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=10 install -y --no-install-recommends \
        git \
        ca-certificates \
        curl \
        netcat-openbsd \
        docker.io \
        gosu \
        python3 \
        maven \
        php-cli \
        unzip \
    && rm -rf /var/lib/apt/lists/*

# 依赖拉取工具链（"拉取依赖文件"开关）：npm install / go mod vendor / composer install
RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=10 install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
# 多架构：按 TARGETARCH 选 Go tarball（默认 amd64，兼容无 BuildKit 的旧构建）
ARG TARGETARCH
RUN GO_TARBALL=go1.22.10.linux-$([ "${TARGETARCH:-amd64}" = "arm64" ] && echo arm64 || echo amd64).tar.gz \
    && curl -fsSL "https://go.dev/dl/$GO_TARBALL" -o /tmp/go.tar.gz \
    && tar -C /usr/local -xzf /tmp/go.tar.gz \
    && rm -f /tmp/go.tar.gz
RUN curl -fsSL https://getcomposer.org/download/2.7.7/composer.phar -o /usr/local/bin/composer \
    && chmod +x /usr/local/bin/composer
ENV PATH="/usr/local/go/bin:${PATH}"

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
