package com.codeaudit.code_audit_backend.eventbus;

import java.nio.file.Paths;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.StringRedisTemplate;

import com.codeaudit.common.artifact.ArtifactStore;
import com.codeaudit.common.artifact.LocalArtifactStore;
import com.codeaudit.common.artifact.S3ArtifactStore;

/**
 * 事件总线与制品存储装配（微服务改造 M0；M1 增加 S3/MinIO 后端切换）。
 *
 * <p>{@link ArtifactStore} 按 {@code artifact-store.backend} 装配：
 * <ul>
 * <li>{@code local}（默认）：{@link LocalArtifactStore} 包住现有 uploads 目录，
 * 读写路径零变化；</li>
 * <li>{@code s3}：{@link S3ArtifactStore}——对象存储（MinIO/S3）为持久真身，
 * {@code uploadFilePath} 目录降级为物化缓存（写穿 + 按需下载），既有读路径零改动。
 * 凭据见 {@code artifact-store.s3.*}；启动时探测桶可达性，不可达仅告警不阻断
 * （运行期 PUT 失败会显式抛错，不会静默退回本地）。</li>
 * </ul>
 *
 * <p>{@link RedisStreamEventBus} 仅在 {@code audit.eventbus.enabled=true} 时创建
 * （默认关闭，零行为差异；compose overlay 开启，见 docker-compose.redis.yml）。
 */
@Configuration
@EnableConfigurationProperties(EventBusProperties.class)
public class EventBusConfig {

    private static final Logger log = LoggerFactory.getLogger(EventBusConfig.class);

    @Bean
    public ArtifactStore artifactStore(
            @Value("${uploadFilePath:${user.home}/.aicodeaudit/uploads/}") String uploadFilePath,
            @Value("${artifact-store.backend:local}") String backend,
            @Value("${artifact-store.s3.endpoint:http://localhost:9000}") String s3Endpoint,
            @Value("${artifact-store.s3.bucket:aicodeaudit-artifacts}") String s3Bucket,
            @Value("${artifact-store.s3.access-key:}") String s3AccessKey,
            @Value("${artifact-store.s3.secret-key:}") String s3SecretKey,
            @Value("${artifact-store.s3.key-prefix:artifacts/}") String s3KeyPrefix) {
        if ("s3".equalsIgnoreCase(backend.trim())) {
            S3ArtifactStore store = new S3ArtifactStore(
                    s3Endpoint, s3Bucket, s3AccessKey, s3SecretKey, s3KeyPrefix,
                    Paths.get(uploadFilePath));
            log.info("ArtifactStore backend=s3 endpoint={} bucket={} prefix={} cacheDir={}",
                    s3Endpoint, s3Bucket, s3KeyPrefix, Paths.get(uploadFilePath).toAbsolutePath());
            if (!store.pingBucket()) {
                log.warn("ArtifactStore s3 桶不可达（endpoint={} bucket={}）——上传将在运行期显式失败，"
                        + "请检查 MinIO 与 artifact-store.s3.* 配置", s3Endpoint, s3Bucket);
            }
            return store;
        }
        if (!"local".equalsIgnoreCase(backend.trim())) {
            log.warn("artifact-store.backend={} 未识别，回退 local", backend);
        }
        return new LocalArtifactStore(uploadFilePath);
    }

    @Bean
    @ConditionalOnProperty(prefix = "audit.eventbus", name = "enabled", havingValue = "true")
    public RedisStreamEventBus redisStreamEventBus(StringRedisTemplate redisTemplate,
            EventBusProperties properties) {
        return new RedisStreamEventBus(redisTemplate, properties);
    }
}
