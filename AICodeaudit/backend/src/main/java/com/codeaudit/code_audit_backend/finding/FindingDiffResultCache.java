package com.codeaudit.code_audit_backend.finding;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanRuntimeMetrics;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

@Component
public class FindingDiffResultCache {

    private final boolean enabled;
    private final Cache<String, Map<String, Object>> cache;
    private final IncrementalScanRuntimeMetrics runtimeMetrics;

    @Autowired
    public FindingDiffResultCache(
            @Value("${finding.diff.cache-enabled:true}") boolean enabled,
            @Value("${finding.diff.cache-ttl-seconds:60}") long ttlSeconds,
            @Value("${finding.diff.cache-max-size:512}") long maxSize,
            IncrementalScanRuntimeMetrics runtimeMetrics) {
        this.enabled = enabled;
        this.runtimeMetrics = runtimeMetrics;
        this.cache = Caffeine.newBuilder()
                .maximumSize(Math.max(1L, maxSize))
                .expireAfterWrite(Math.max(1L, ttlSeconds), TimeUnit.SECONDS)
                .build();
    }

    FindingDiffResultCache(boolean enabled, long ttlSeconds, long maxSize) {
        this(enabled, ttlSeconds, maxSize, null);
    }

    public Map<String, Object> get(Long projectId, Long baseTaskId, Long targetTaskId) {
        Map<String, Object> cached = enabled
                ? cache.getIfPresent(key(projectId, baseTaskId, targetTaskId))
                : null;
        recordLookup(cached != null);
        return cached != null ? copyMap(cached) : null;
    }

    public void put(Long projectId, Long baseTaskId, Long targetTaskId, Map<String, Object> result) {
        if (enabled && result != null) {
            cache.put(key(projectId, baseTaskId, targetTaskId), copyMap(result));
            if (runtimeMetrics != null) {
                runtimeMetrics.recordDiffPut(cache.estimatedSize());
            }
        }
    }

    public void invalidateProject(Long projectId) {
        if (!enabled || projectId == null) {
            return;
        }
        String prefix = projectId + ":";
        long invalidated = 0L;
        for (String key : cache.asMap().keySet()) {
            if (key.startsWith(prefix)) {
                cache.invalidate(key);
                invalidated++;
            }
        }
        cache.cleanUp();
        if (runtimeMetrics != null) {
            runtimeMetrics.recordDiffInvalidation(invalidated, cache.estimatedSize());
        }
    }

    public void invalidateProjectAfterCommit(Long projectId) {
        invalidateProject(projectId);
        if (projectId == null || !TransactionSynchronizationManager.isSynchronizationActive()) {
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                invalidateProject(projectId);
            }
        });
    }

    private String key(Long projectId, Long baseTaskId, Long targetTaskId) {
        return projectId + ":" + baseTaskId + ":" + targetTaskId;
    }

    private void recordLookup(boolean hit) {
        if (runtimeMetrics != null) {
            runtimeMetrics.recordDiffLookup(enabled, hit, cache.estimatedSize());
        }
    }

    private Map<String, Object> copyMap(Map<?, ?> source) {
        Map<String, Object> copy = new LinkedHashMap<String, Object>();
        for (Map.Entry<?, ?> entry : source.entrySet()) {
            copy.put(String.valueOf(entry.getKey()), copyValue(entry.getValue()));
        }
        return copy;
    }

    private Object copyValue(Object value) {
        if (value instanceof Map) {
            return copyMap((Map<?, ?>) value);
        }
        if (value instanceof List) {
            List<Object> copy = new ArrayList<Object>();
            for (Object item : (List<?>) value) {
                copy.add(copyValue(item));
            }
            return copy;
        }
        if (value instanceof Set) {
            Set<Object> copy = new LinkedHashSet<Object>();
            for (Object item : (Set<?>) value) {
                copy.add(copyValue(item));
            }
            return copy;
        }
        return value;
    }
}
