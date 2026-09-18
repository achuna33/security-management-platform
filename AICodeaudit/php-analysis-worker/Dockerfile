# php-analysis-worker HTTP 承载镜像（worker-v2 契约）
#
# 基础镜像 composer:2（PHP >=8.1 CLI，与 CI 门禁 php-sast-gate.sh 同运行时家族）。
# vendor 随仓库提交，构建无需网络拉取依赖。

FROM composer:2
WORKDIR /app
COPY composer.json ./
COPY bin ./bin
COPY src ./src
COPY vendor ./vendor
RUN chmod +x /app/bin/php-worker-entry /app/bin/heartbeat.php
EXPOSE 18087
# worker-v2 HTTP + companion heartbeat CLI (php -S has no timer)
CMD ["/app/bin/php-worker-entry"]
