package com.codeaudit.code_audit_backend.security;

import java.util.concurrent.ConcurrentHashMap;

/**
 * 线程安全、带 TTL 的简易内存缓存（JDK 8，无额外依赖）。
 */
final class TtlConcurrentCache<K, V> {

    private static final class Entry<V> {
        private final V value;
        private final long expiresAt;

        private Entry(V value, long expiresAt) {
            this.value = value;
            this.expiresAt = expiresAt;
        }
    }

    private final ConcurrentHashMap<K, Entry<V>> map = new ConcurrentHashMap<K, Entry<V>>();
    private final long ttlMillis;

    TtlConcurrentCache(long ttlMillis) {
        this.ttlMillis = ttlMillis;
    }

    V get(K key) {
        Entry<V> entry = map.get(key);
        if (entry == null) {
            return null;
        }
        if (System.currentTimeMillis() > entry.expiresAt) {
            map.remove(key, entry);
            return null;
        }
        return entry.value;
    }

    void put(K key, V value) {
        map.put(key, new Entry<V>(value, System.currentTimeMillis() + ttlMillis));
    }

    void invalidate(K key) {
        map.remove(key);
    }

    void clear() {
        map.clear();
    }
}
