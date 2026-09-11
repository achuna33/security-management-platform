package com.codeaudit.code_audit_backend.audit.ai.codestore;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * 补码内容库 Redis L2(可选增强,docs §3.3/§17)。
 *
 * <p>key = cs:blk:{projectId}:{fileUuid}:{contentKey}——**必须含 fileUuid 防版本串读**;
 * 值为内容寻址正文(不可变),TTL 即会话热度窗口,无需主动失效。
 *
 * <p>fail-open 纪律:Redis 不可用/未配置/开关关闭时全部静默跳过,正确性由 blob 层保证;
 * 任何异常吞掉只记 debug,不得影响取码路径延迟与可用性。
 */
@Slf4j
@Component
public class CodeStoreRedisCache {

    private final ObjectProvider<StringRedisTemplate> templateProvider;

    @Value("${ai.audit.code-store-redis-l2-enabled:false}")
    private boolean enabled;

    /** 会话热度窗口;正文不可变,过期仅意味着回源 blob。 */
    @Value("${ai.audit.code-store-redis-ttl-seconds:900}")
    private long ttlSeconds;

    public CodeStoreRedisCache(ObjectProvider<StringRedisTemplate> templateProvider) {
        this.templateProvider = templateProvider;
    }

    public boolean isEnabled() {
        return enabled;
    }

    /** 命中返回正文;未启用/不可用/未命中返回 null。 */
    public String get(long projectId, String fileUuid, String contentKey) {
        if (!enabled || templateProvider == null || contentKey == null || contentKey.isEmpty()) {
            return null;
        }
        try {
            StringRedisTemplate template = templateProvider.getIfAvailable();
            if (template == null) {
                return null;
            }
            return template.opsForValue().get(key(projectId, fileUuid, contentKey));
        } catch (Exception e) {
            log.debug("code-store redis get failed key={}: {}", contentKey, e.getMessage());
            return null;
        }
    }

    /** 写入;失败静默(仅损失一次缓存机会)。 */
    public void put(long projectId, String fileUuid, String contentKey, String content) {
        if (!enabled || templateProvider == null || contentKey == null || contentKey.isEmpty()
                || content == null || content.isEmpty()) {
            return;
        }
        try {
            StringRedisTemplate template = templateProvider.getIfAvailable();
            if (template == null) {
                return;
            }
            template.opsForValue().set(key(projectId, fileUuid, contentKey), content,
                    Duration.ofSeconds(Math.max(60, ttlSeconds)));
        } catch (Exception e) {
            log.debug("code-store redis put failed key={}: {}", contentKey, e.getMessage());
        }
    }

    private static String key(long projectId, String fileUuid, String contentKey) {
        return "cs:blk:" + projectId + ":" + fileUuid + ":" + contentKey;
    }
}
