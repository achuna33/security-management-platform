package com.codeaudit.code_audit_backend.eventbus;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.StringRedisTemplate;

import com.codeaudit.common.artifact.ArtifactStore;
import com.codeaudit.common.artifact.LocalArtifactStore;

/**
 * 事件总线与制品存储装配（微服务改造 M0）。
 *
 * <p>{@link ArtifactStore} 无条件注册——本地实现包住现有 uploads 目录布局，
 * 读写路径零变化；S3/MinIO 实现在 M1 拆 scan-orchestrator 时引入。
 *
 * <p>{@link RedisStreamEventBus} 仅在 {@code audit.eventbus.enabled=true} 时创建
 * （默认关闭，零行为差异；compose overlay 开启，见 docker-compose.redis.yml）。
 */
@Configuration
@EnableConfigurationProperties(EventBusProperties.class)
public class EventBusConfig {

    @Bean
    public ArtifactStore artifactStore(
            @Value("${uploadFilePath:${user.dir}/uploads/}") String uploadFilePath) {
        return new LocalArtifactStore(uploadFilePath);
    }

    @Bean
    @ConditionalOnProperty(prefix = "audit.eventbus", name = "enabled", havingValue = "true")
    public RedisStreamEventBus redisStreamEventBus(StringRedisTemplate redisTemplate,
            EventBusProperties properties) {
        return new RedisStreamEventBus(redisTemplate, properties);
    }
}
