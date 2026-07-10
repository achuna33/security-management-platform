package com.codeaudit.code_audit_backend.license;

import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

@Component
public class LicenseBootstrapRateLimiter {

    private final LicenseProperties properties;
    private final Map<String, Window> windows = new ConcurrentHashMap<String, Window>();

    public LicenseBootstrapRateLimiter(LicenseProperties properties) {
        this.properties = properties;
    }

    public boolean tryAcquire(String clientKey) {
        int limit = properties.getBootstrapUploadRateLimitPerHour();
        if (limit <= 0) {
            return true;
        }
        long hour = System.currentTimeMillis() / 3600000L;
        String key = clientKey + ":" + hour;
        Window window = windows.get(key);
        if (window == null) {
            Window created = new Window();
            Window existing = windows.putIfAbsent(key, created);
            window = existing != null ? existing : created;
        }
        return window.count.incrementAndGet() <= limit;
    }

    private static final class Window {
        private final AtomicInteger count = new AtomicInteger(0);
    }
}
