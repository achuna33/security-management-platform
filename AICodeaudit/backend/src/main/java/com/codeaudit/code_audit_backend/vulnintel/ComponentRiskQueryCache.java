package com.codeaudit.code_audit_backend.vulnintel;

import com.codeaudit.code_audit_backend.dto.ComponentRiskSearchResultDTO;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 组件风险查询短期缓存，减轻重复搜索与外网压力。
 */
@Component
public class ComponentRiskQueryCache {

    private static final class CacheEntry {
        private final ComponentRiskSearchResultDTO value;
        private final long expiresAtMs;

        private CacheEntry(ComponentRiskSearchResultDTO value, long expiresAtMs) {
            this.value = value;
            this.expiresAtMs = expiresAtMs;
        }
    }

    private final Map<String, CacheEntry> store = new ConcurrentHashMap<String, CacheEntry>();

    @Value("${component.risk.cache-enabled:true}")
    private boolean enabled;

    @Value("${component.risk.cache-ttl-seconds:300}")
    private int ttlSeconds;

    public ComponentRiskSearchResultDTO get(String key) {
        if (!enabled || key == null) {
            return null;
        }
        evictExpired();
        CacheEntry entry = store.get(key);
        if (entry == null || entry.expiresAtMs < System.currentTimeMillis()) {
            if (entry != null) {
                store.remove(key, entry);
            }
            return null;
        }
        return entry.value;
    }

    public void put(String key, ComponentRiskSearchResultDTO value) {
        if (!enabled || key == null || value == null) {
            return;
        }
        long expiresAt = System.currentTimeMillis() + Math.max(30, ttlSeconds) * 1000L;
        store.put(key, new CacheEntry(value, expiresAt));
    }

    public static String buildKey(String searchType, String ecosystem, String keyword, String version) {
        StringBuilder sb = new StringBuilder();
        sb.append(searchType != null ? searchType.trim().toLowerCase() : "component");
        sb.append('|').append(ecosystem != null ? ecosystem.trim() : "all");
        sb.append('|').append(keyword != null ? keyword.trim().toLowerCase() : "");
        if (version != null && version.trim().length() > 0) {
            sb.append('|').append(version.trim());
        }
        return sb.toString();
    }

    private void evictExpired() {
        if (store.size() < 64) {
            return;
        }
        long now = System.currentTimeMillis();
        Iterator<Map.Entry<String, CacheEntry>> it = store.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, CacheEntry> entry = it.next();
            if (entry.getValue().expiresAtMs < now) {
                it.remove();
            }
        }
    }
}
