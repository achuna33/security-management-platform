package com.codeaudit.code_audit_backend.analysis;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 默认引擎进程内分析结果缓存（DEFAULT-P1-06）：TTL + 容量淘汰，防止 completedResults 无界增长。
 */
public final class AnalysisResultRetentionCache {

    public static final long DEFAULT_TTL_MILLIS = 30L * 60L * 1000L;
    public static final int DEFAULT_MAX_SIZE = 256;

    private static final class Entry {
        final AnalysisResult result;
        final long expiresAtMillis;

        Entry(AnalysisResult result, long expiresAtMillis) {
            this.result = result;
            this.expiresAtMillis = expiresAtMillis;
        }
    }

    private final long ttlMillis;
    private final int maxSize;
    private final MillisClock clock;
    private final LinkedHashMap<String, Entry> entries = new LinkedHashMap<String, Entry>(16, 0.75f, true);

    public interface MillisClock {
        long now();
    }

    public AnalysisResultRetentionCache() {
        this(DEFAULT_TTL_MILLIS, DEFAULT_MAX_SIZE, new MillisClock() {
            @Override
            public long now() {
                return System.currentTimeMillis();
            }
        });
    }

    public AnalysisResultRetentionCache(long ttlMillis, int maxSize, MillisClock clock) {
        this.ttlMillis = ttlMillis < 1L ? DEFAULT_TTL_MILLIS : ttlMillis;
        this.maxSize = maxSize < 1 ? DEFAULT_MAX_SIZE : maxSize;
        this.clock = clock != null ? clock : new MillisClock() {
            @Override
            public long now() {
                return System.currentTimeMillis();
            }
        };
    }

    public synchronized void put(String analysisRunId, AnalysisResult result) {
        if (analysisRunId == null || result == null) {
            return;
        }
        evictExpired();
        entries.put(analysisRunId, new Entry(result, clock.now() + ttlMillis));
        evictOverflow();
    }

    public synchronized AnalysisResult get(String analysisRunId) {
        if (analysisRunId == null) {
            return null;
        }
        Entry entry = entries.get(analysisRunId);
        if (entry == null) {
            return null;
        }
        if (entry.expiresAtMillis <= clock.now()) {
            entries.remove(analysisRunId);
            return null;
        }
        return entry.result;
    }

    public synchronized void remove(String analysisRunId) {
        if (analysisRunId != null) {
            entries.remove(analysisRunId);
        }
    }

    public synchronized int size() {
        evictExpired();
        return entries.size();
    }

    private void evictExpired() {
        long now = clock.now();
        Iterator<Map.Entry<String, Entry>> iterator = entries.entrySet().iterator();
        while (iterator.hasNext()) {
            if (iterator.next().getValue().expiresAtMillis <= now) {
                iterator.remove();
            }
        }
    }

    private void evictOverflow() {
        while (entries.size() > maxSize) {
            Iterator<String> iterator = entries.keySet().iterator();
            if (!iterator.hasNext()) {
                return;
            }
            iterator.next();
            iterator.remove();
        }
    }
}
