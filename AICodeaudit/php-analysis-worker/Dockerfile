# php-analysis-worker HTTP 承载镜像（worker-v2 契约）
#
# 两阶段：deps 阶段按 composer.lock 安装依赖，运行阶段沿用 composer:2
# （PHP >=8.1 CLI，与 CI 门禁 php-sast-gate.sh 同运行时家族）。
# vendor/ 不入库（见 .gitignore），因此依赖必须在镜像内安装——此前直接 COPY vendor，
# 干净克隆上构建必然失败。deps 阶段只依赖 composer.json / composer.lock，源码变更不触发重装。
# 应用命名空间靠 composer.json 的 PSR-4 映射（src/）在运行期解析，deps 阶段无需源码。

FROM composer:2 AS deps
WORKDIR /build
COPY composer.json composer.lock ./
RUN composer install --no-dev --no-interaction --no-progress --optimize-autoloader --no-scripts

FROM composer:2
WORKDIR /app
COPY composer.json ./
COPY bin ./bin
COPY src ./src
COPY --from=deps /build/vendor ./vendor
RUN chmod +x /app/bin/php-worker-entry /app/bin/heartbeat.php
EXPOSE 18087
# worker-v2 HTTP + companion heartbeat CLI (php -S has no timer)
CMD ["/app/bin/php-worker-entry"]
