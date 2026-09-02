package com.codeaudit.code_audit_backend.scan.incremental;

import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

@Component
public class IncrementalScanRuntimeMetrics {

    private final AtomicLong planTotal = new AtomicLong();
    private final AtomicLong planDurationNanos = new AtomicLong();
    private final AtomicLong requestedIncremental = new AtomicLong();
    private final AtomicLong effectiveFull = new AtomicLong();
    private final AtomicLong effectiveIncremental = new AtomicLong();
    private final AtomicLong effectiveIdentical = new AtomicLong();
    private final AtomicLong totalChangedFiles = new AtomicLong();
    private final AtomicLong totalImpactMethods = new AtomicLong();
    private final AtomicLong totalImpactClasses = new AtomicLong();
    private final ConcurrentHashMap<String, AtomicLong> fallbackReasons =
            new ConcurrentHashMap<String, AtomicLong>();

    private final AtomicLong manifestHit = new AtomicLong();
    private final AtomicLong manifestMiss = new AtomicLong();
    private final AtomicLong manifestSkipped = new AtomicLong();
    private final AtomicLong manifestBuild = new AtomicLong();
    private final AtomicLong manifestBuildFailure = new AtomicLong();
    private final AtomicLong manifestBuildNanos = new AtomicLong();
    private final AtomicLong manifestCorrupt = new AtomicLong();
    private final AtomicLong manifestPersisted = new AtomicLong();
    private final AtomicLong manifestPersistFailure = new AtomicLong();
    private final AtomicLong manifestCleanup = new AtomicLong();
    private final AtomicLong manifestCleanupDeleted = new AtomicLong();
    private final AtomicLong manifestCleanupFailure = new AtomicLong();

    private final AtomicLong diffHit = new AtomicLong();
    private final AtomicLong diffMiss = new AtomicLong();
    private final AtomicLong diffDisabled = new AtomicLong();
    private final AtomicLong diffPut = new AtomicLong();
    private final AtomicLong diffInvalidation = new AtomicLong();
    private final AtomicLong diffInvalidatedEntries = new AtomicLong();
    private final AtomicLong diffEstimatedSize = new AtomicLong();

    private final AtomicLong resultMerge = new AtomicLong();
    private final AtomicLong resultMergeNanos = new AtomicLong();
    private final AtomicLong resultMergeIdentical = new AtomicLong();
    private final AtomicLong resultMergeIncremental = new AtomicLong();
    private final AtomicLong resultCarriedForward = new AtomicLong();
    private final AtomicLong resultMergeFailure = new AtomicLong();
    private final AtomicLong resultBatchExecutions = new AtomicLong();
    private final AtomicLong resultBatchRows = new AtomicLong();

    public void recordPlan(String requestedMode, IncrementalScanPlan plan, long elapsedNanos) {
        planTotal.incrementAndGet();
        planDurationNanos.addAndGet(Math.max(0L, elapsedNanos));
        if (ScanOptions.MODE_INCREMENTAL.equalsIgnoreCase(normalize(requestedMode))
                || ScanOptions.MODE_AUTO.equalsIgnoreCase(normalize(requestedMode))) {
            requestedIncremental.incrementAndGet();
        }
        if (plan == null || plan.getMode() == null || plan.getMode() == IncrementalScanMode.FULL) {
            effectiveFull.incrementAndGet();
            incrementReason(classifyFallback(plan != null ? plan.getReason() : null));
            return;
        }
        if (plan.getMode() == IncrementalScanMode.IDENTICAL) {
            effectiveIdentical.incrementAndGet();
        } else {
            effectiveIncremental.incrementAndGet();
        }
        totalChangedFiles.addAndGet(plan.safeChangedFiles().size());
        totalImpactMethods.addAndGet(plan.safeImpactMethodIds().size());
        totalImpactClasses.addAndGet(plan.safeImpactClassNames().size());
    }

    public void recordManifestHit() {
        manifestHit.incrementAndGet();
    }

    public void recordManifestMiss() {
        manifestMiss.incrementAndGet();
    }

    public void recordManifestSkipped() {
        manifestSkipped.incrementAndGet();
    }

    public void recordManifestBuild(long elapsedNanos, boolean success) {
        manifestBuild.incrementAndGet();
        manifestBuildNanos.addAndGet(Math.max(0L, elapsedNanos));
        if (!success) {
            manifestBuildFailure.incrementAndGet();
        }
    }

    public void recordManifestCorrupt() {
        manifestCorrupt.incrementAndGet();
    }

    public void recordManifestPersisted() {
        manifestPersisted.incrementAndGet();
    }

    public void recordManifestPersistFailure() {
        manifestPersistFailure.incrementAndGet();
    }

    public void recordManifestCleanup(int deleted, boolean success) {
        manifestCleanup.incrementAndGet();
        manifestCleanupDeleted.addAndGet(Math.max(0, deleted));
        if (!success) {
            manifestCleanupFailure.incrementAndGet();
        }
    }

    public void recordDiffLookup(boolean enabled, boolean hit, long estimatedSize) {
        if (!enabled) {
            diffDisabled.incrementAndGet();
        } else if (hit) {
            diffHit.incrementAndGet();
        } else {
            diffMiss.incrementAndGet();
        }
        diffEstimatedSize.set(Math.max(0L, estimatedSize));
    }

    public void recordDiffPut(long estimatedSize) {
        diffPut.incrementAndGet();
        diffEstimatedSize.set(Math.max(0L, estimatedSize));
    }

    public void recordDiffInvalidation(long invalidatedEntries, long estimatedSize) {
        diffInvalidation.incrementAndGet();
        diffInvalidatedEntries.addAndGet(Math.max(0L, invalidatedEntries));
        diffEstimatedSize.set(Math.max(0L, estimatedSize));
    }

    public void recordResultMerge(IncrementalScanPlan plan, int carriedForward, long elapsedNanos) {
        recordResultMergeAttempt(plan, elapsedNanos);
        resultCarriedForward.addAndGet(Math.max(0, carriedForward));
    }

    public void recordResultMergeFailure(IncrementalScanPlan plan, long elapsedNanos) {
        recordResultMergeAttempt(plan, elapsedNanos);
        resultMergeFailure.incrementAndGet();
    }

    public void recordResultBatch(int rows) {
        resultBatchExecutions.incrementAndGet();
        resultBatchRows.addAndGet(Math.max(0, rows));
    }

    private void recordResultMergeAttempt(IncrementalScanPlan plan, long elapsedNanos) {
        resultMerge.incrementAndGet();
        resultMergeNanos.addAndGet(Math.max(0L, elapsedNanos));
        if (plan != null && plan.isIdenticalReplay()) {
            resultMergeIdentical.incrementAndGet();
        } else if (plan != null && plan.isIncremental()) {
            resultMergeIncremental.incrementAndGet();
        }
    }

    public Map<String, Object> snapshot() {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("plans", planSnapshot());
        result.put("manifestCache", manifestSnapshot());
        result.put("findingDiffCache", diffSnapshot());
        result.put("resultMerge", resultMergeSnapshot());
        return result;
    }

    String fallbackCode(String reason) {
        return classifyFallback(reason);
    }

    private Map<String, Object> planSnapshot() {
        long samples = planTotal.get();
        Map<String, Object> plans = new LinkedHashMap<String, Object>();
        plans.put("total", samples);
        plans.put("requestedIncremental", requestedIncremental.get());
        plans.put("effectiveFull", effectiveFull.get());
        plans.put("effectiveIncremental", effectiveIncremental.get());
        plans.put("effectiveIdentical", effectiveIdentical.get());
        plans.put("avgDurationMs", averageMillis(planDurationNanos.get(), samples));
        plans.put("avgChangedFiles", average(totalChangedFiles.get(), nonFullPlanCount()));
        plans.put("avgImpactMethods", average(totalImpactMethods.get(), nonFullPlanCount()));
        plans.put("avgImpactClasses", average(totalImpactClasses.get(), nonFullPlanCount()));
        Map<String, Long> reasons = new TreeMap<String, Long>();
        for (Map.Entry<String, AtomicLong> entry : fallbackReasons.entrySet()) {
            reasons.put(entry.getKey(), entry.getValue().get());
        }
        plans.put("fallbackReasons", reasons);
        return plans;
    }

    private Map<String, Object> manifestSnapshot() {
        long builds = manifestBuild.get();
        Map<String, Object> manifest = new LinkedHashMap<String, Object>();
        manifest.put("hit", manifestHit.get());
        manifest.put("miss", manifestMiss.get());
        manifest.put("skippedNoSha", manifestSkipped.get());
        manifest.put("build", builds);
        manifest.put("buildFailure", manifestBuildFailure.get());
        manifest.put("avgBuildMs", averageMillis(manifestBuildNanos.get(), builds));
        manifest.put("corrupt", manifestCorrupt.get());
        manifest.put("persisted", manifestPersisted.get());
        manifest.put("persistFailure", manifestPersistFailure.get());
        manifest.put("cleanup", manifestCleanup.get());
        manifest.put("cleanupDeleted", manifestCleanupDeleted.get());
        manifest.put("cleanupFailure", manifestCleanupFailure.get());
        return manifest;
    }

    private Map<String, Object> diffSnapshot() {
        long hit = diffHit.get();
        long miss = diffMiss.get();
        Map<String, Object> diff = new LinkedHashMap<String, Object>();
        diff.put("hit", hit);
        diff.put("miss", miss);
        diff.put("disabledLookup", diffDisabled.get());
        diff.put("hitRate", ratio(hit, hit + miss));
        diff.put("put", diffPut.get());
        diff.put("invalidation", diffInvalidation.get());
        diff.put("invalidatedEntries", diffInvalidatedEntries.get());
        diff.put("estimatedSize", diffEstimatedSize.get());
        return diff;
    }

    private Map<String, Object> resultMergeSnapshot() {
        long merges = resultMerge.get();
        Map<String, Object> merge = new LinkedHashMap<String, Object>();
        merge.put("total", merges);
        merge.put("incremental", resultMergeIncremental.get());
        merge.put("identical", resultMergeIdentical.get());
        merge.put("failure", resultMergeFailure.get());
        merge.put("carriedForward", resultCarriedForward.get());
        merge.put("batchExecutions", resultBatchExecutions.get());
        merge.put("batchRows", resultBatchRows.get());
        merge.put("avgCarriedForward", average(resultCarriedForward.get(), merges));
        merge.put("avgDurationMs", averageMillis(resultMergeNanos.get(), merges));
        return merge;
    }

    private long nonFullPlanCount() {
        return effectiveIncremental.get() + effectiveIdentical.get();
    }

    private double average(long total, long samples) {
        return samples == 0L ? 0.0 : ((double) total) / samples;
    }

    private double averageMillis(long nanos, long samples) {
        return samples == 0L ? 0.0 : ((double) nanos) / samples / 1_000_000.0;
    }

    private double ratio(long numerator, long denominator) {
        return denominator == 0L ? 0.0 : ((double) numerator) / denominator;
    }

    private void incrementReason(String reason) {
        fallbackReasons.computeIfAbsent(reason, key -> new AtomicLong()).incrementAndGet();
    }

    private String classifyFallback(String reason) {
        String value = normalize(reason);
        if (!StringUtils.hasText(value)) {
            return "unknown";
        }
        if (value.contains("首次扫描")) {
            return "first_scan";
        }
        if (value.contains("scanmode=full") || value.contains("未启用增量")) {
            return "disabled_or_full";
        }
        if (value.contains("非增量扫描请求")) {
            return "non_incremental_request";
        }
        if (value.contains("auto 模式")) {
            return "auto_non_ci";
        }
        if (value.contains("无可用基线")) {
            return "no_baseline";
        }
        if (value.contains("当前任务制品缺失")) {
            return "current_artifact_missing";
        }
        if (value.contains("基线任务制品") && value.contains("manifest")) {
            return "baseline_artifact_missing";
        }
        if (value.contains("未检测到可扫描")) {
            return "no_changed_files";
        }
        if (value.contains("变更文件数超过")) {
            return "changed_files_limit";
        }
        if (value.contains("变更占比超过")) {
            return "change_ratio_limit";
        }
        if (value.contains("规划异常")) {
            return "planning_error";
        }
        return "other";
    }

    private String normalize(String value) {
        return value == null ? "" : value.trim().toLowerCase();
    }
}
