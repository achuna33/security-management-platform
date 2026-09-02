package com.codeaudit.code_audit_backend.scan.incremental;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class IncrementalScanRuntimeMetricsTest {

    @Test
    void snapshotAggregatesPlansCachesAndStableFallbackReasons() {
        IncrementalScanRuntimeMetrics metrics = new IncrementalScanRuntimeMetrics();
        metrics.recordPlan(
                ScanOptions.MODE_INCREMENTAL,
                IncrementalScanPlan.fullScan("变更占比超过阈值: 0.8"),
                2_000_000L);
        metrics.recordPlan(
                ScanOptions.MODE_AUTO,
                IncrementalScanPlan.builder()
                        .mode(IncrementalScanMode.INCREMENTAL)
                        .changedFiles(Arrays.asList("A.java", "B.java"))
                        .impactMethodIds(Collections.singleton("m1"))
                        .impactClassNames(Collections.singleton("A"))
                        .build(),
                4_000_000L);
        metrics.recordManifestMiss();
        metrics.recordManifestBuild(6_000_000L, true);
        metrics.recordManifestPersisted();
        metrics.recordManifestCleanup(3, true);
        metrics.recordDiffLookup(true, false, 0L);
        metrics.recordDiffPut(1L);
        metrics.recordDiffLookup(true, true, 1L);
        metrics.recordDiffInvalidation(1L, 0L);
        metrics.recordResultMerge(
                IncrementalScanPlan.builder().mode(IncrementalScanMode.INCREMENTAL).build(),
                5,
                8_000_000L);
        metrics.recordResultBatch(3);

        Map<String, Object> snapshot = metrics.snapshot();
        Map<String, Object> plans = castMap(snapshot.get("plans"));
        Map<String, Object> reasons = castMap(plans.get("fallbackReasons"));
        Map<String, Object> manifest = castMap(snapshot.get("manifestCache"));
        Map<String, Object> diff = castMap(snapshot.get("findingDiffCache"));
        Map<String, Object> resultMerge = castMap(snapshot.get("resultMerge"));

        assertEquals(2L, plans.get("total"));
        assertEquals(2L, plans.get("requestedIncremental"));
        assertEquals(1L, plans.get("effectiveFull"));
        assertEquals(1L, plans.get("effectiveIncremental"));
        assertEquals(3.0, (Double) plans.get("avgDurationMs"), 0.001);
        assertEquals(1L, reasons.get("change_ratio_limit"));
        assertEquals(1L, manifest.get("miss"));
        assertEquals(6.0, (Double) manifest.get("avgBuildMs"), 0.001);
        assertEquals(3L, manifest.get("cleanupDeleted"));
        assertEquals(1L, diff.get("hit"));
        assertEquals(1L, diff.get("miss"));
        assertEquals(0.5, (Double) diff.get("hitRate"), 0.001);
        assertEquals(0L, diff.get("estimatedSize"));
        assertEquals(5L, resultMerge.get("carriedForward"));
        assertEquals(1L, resultMerge.get("batchExecutions"));
        assertEquals(3L, resultMerge.get("batchRows"));
        assertEquals(8.0, (Double) resultMerge.get("avgDurationMs"), 0.001);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> castMap(Object value) {
        return (Map<String, Object>) value;
    }
}
