package com.codeaudit.code_audit_backend.analysis;

import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class AnalysisResultRetentionCacheTest {

    @Test
    void expiresEntriesAfterTtl() {
        final AtomicLong now = new AtomicLong(1_000L);
        AnalysisResultRetentionCache cache = new AnalysisResultRetentionCache(100L, 8, new AnalysisResultRetentionCache.MillisClock() {
            @Override
            public long now() {
                return now.get();
            }
        });
        cache.put("r1", AnalysisResult.completed("r1", "INTERNAL_FAST", "FAST", null, 1L));

        assertEquals("r1", cache.get("r1").getAnalysisRunId());
        now.set(1_200L);
        assertNull(cache.get("r1"));
        assertEquals(0, cache.size());
    }

    @Test
    void evictsOldestWhenOverCapacity() {
        final AtomicLong now = new AtomicLong(1_000L);
        AnalysisResultRetentionCache cache = new AnalysisResultRetentionCache(60_000L, 2, new AnalysisResultRetentionCache.MillisClock() {
            @Override
            public long now() {
                return now.get();
            }
        });
        cache.put("a", AnalysisResult.completed("a", "INTERNAL_FAST", "FAST", null, 1L));
        cache.put("b", AnalysisResult.completed("b", "INTERNAL_FAST", "FAST", null, 1L));
        cache.put("c", AnalysisResult.completed("c", "INTERNAL_FAST", "FAST", null, 1L));

        assertEquals(2, cache.size());
        assertNull(cache.get("a"));
        assertEquals("b", cache.get("b").getAnalysisRunId());
        assertEquals("c", cache.get("c").getAnalysisRunId());
    }
}
