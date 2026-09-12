# php-analysis-worker HTTP 承载镜像（worker-v1 契约，M2 HTTP 化 / TODO-021 服务化）
#
# 基础镜像 composer:2（PHP >=8.1 CLI，与 CI 门禁 php-sast-gate.sh 同运行时家族）。
# vendor 随仓库提交，构建无需网络拉取依赖。

FROM composer:2
WORKDIR /app
COPY composer.json ./
COPY bin ./bin
COPY src ./src
COPY vendor ./vendor
EXPOSE 18087
# worker-v1：capabilities / analysis-runs / result / cancel + 统一错误契约
CMD ["php", "-S", "0.0.0.0:18087", "bin/php-server"]
