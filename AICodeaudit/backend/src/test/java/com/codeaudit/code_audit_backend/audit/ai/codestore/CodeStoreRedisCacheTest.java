package com.codeaudit.code_audit_backend.audit.ai.codestore;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Redis L2 契约(§3.3):key 含 fileUuid 防版本串读;fail-open(异常/未启用/无 bean 静默跳过);
 * 命中回源免读 blob;TTL 生效。
 */
class CodeStoreRedisCacheTest {

    private StringRedisTemplate template;
    @SuppressWarnings("unchecked")
    private final ObjectProvider<StringRedisTemplate> provider = mock(ObjectProvider.class);
    private ValueOperations<String, String> valueOps;
    private CodeStoreRedisCache cache;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        template = mock(StringRedisTemplate.class);
        valueOps = mock(ValueOperations.class);
        when(template.opsForValue()).thenReturn(valueOps);
        when(provider.getIfAvailable()).thenReturn(template);
        cache = new CodeStoreRedisCache(provider);
        ReflectionTestUtils.setField(cache, "enabled", true);
        ReflectionTestUtils.setField(cache, "ttlSeconds", 900L);
    }

    @Test
    void getHit_missPut_withFileUuidKeyAndTtl() {
        when(valueOps.get("cs:blk:1:uuid-zip:abc")).thenReturn("content-a");
        assertEquals("content-a", cache.get(1L, "uuid-zip", "abc"));

        cache.put(1L, "uuid-zip", "abc", "content-a");
        verify(valueOps).set(eq("cs:blk:1:uuid-zip:abc"), eq("content-a"), any(Duration.class));

        when(valueOps.get(anyString())).thenReturn(null);
        assertNull(cache.get(1L, "uuid-zip", "abc"));
    }

    @Test
    void disabled_skipsRedisEntirely() {
        ReflectionTestUtils.setField(cache, "enabled", false);
        assertNull(cache.get(1L, "uuid-zip", "abc"));
        cache.put(1L, "uuid-zip", "abc", "content");
        verify(valueOps, never()).set(anyString(), anyString(), any(Duration.class));
    }

    @Test
    void redisException_failOpen() {
        when(valueOps.get(anyString())).thenThrow(new RuntimeException("connection refused"));
        assertNull(cache.get(1L, "uuid-zip", "abc"));
        Mockito.doThrow(new RuntimeException("down"))
                .when(valueOps).set(anyString(), anyString(), any(Duration.class));
        cache.put(1L, "uuid-zip", "abc", "content"); // 不得抛出
    }

    @Test
    void templateAbsent_failOpen() {
        when(provider.getIfAvailable()).thenReturn(null);
        assertNull(cache.get(1L, "uuid-zip", "abc"));
        cache.put(1L, "uuid-zip", "abc", "content");
        verify(valueOps, never()).set(anyString(), anyString(), any(Duration.class));
    }
}
