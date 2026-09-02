package com.codeaudit.code_audit_backend.scan;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;

@Component
public class MemoryPressureGuard {

    private final boolean enabled;
    private final double warnThreshold;
    private final double rejectThreshold;

    public MemoryPressureGuard(
            @Value("${scan.memory-guard.enabled:true}") boolean enabled,
            @Value("${scan.memory-guard.warn-threshold:0.80}") double warnThreshold,
            @Value("${scan.memory-guard.reject-threshold:0.90}") double rejectThreshold) {
        this.enabled = enabled;
        this.warnThreshold = normalizeThreshold(warnThreshold, 0.80D);
        this.rejectThreshold = normalizeThreshold(rejectThreshold, 0.90D);
    }

    public boolean shouldRejectNewWork() {
        return enabled && currentHeapUsageRatio() >= rejectThreshold;
    }

    public boolean shouldWarn() {
        return enabled && currentHeapUsageRatio() >= warnThreshold;
    }

    public void rejectIfNecessary(String operation) {
        if (shouldRejectNewWork()) {
            throw new ScanResourceBusyException(buildRejectMessage(operation));
        }
    }

    public String buildRejectMessage(String operation) {
        Map<String, Object> snapshot = snapshot();
        return operation + "暂缓执行：JVM 内存水位过高，当前使用率 "
                + snapshot.get("heapUsagePercent") + "%，阈值 "
                + Math.round(rejectThreshold * 100D) + "%";
    }

    public Map<String, Object> snapshot() {
        Runtime runtime = Runtime.getRuntime();
        long max = runtime.maxMemory();
        long total = runtime.totalMemory();
        long free = runtime.freeMemory();
        long used = Math.max(0L, total - free);
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("enabled", enabled);
        snapshot.put("heapUsedBytes", used);
        snapshot.put("heapMaxBytes", max);
        snapshot.put("heapUsagePercent", Math.round(currentHeapUsageRatio() * 10000D) / 100D);
        snapshot.put("warnThresholdPercent", Math.round(warnThreshold * 100D));
        snapshot.put("rejectThresholdPercent", Math.round(rejectThreshold * 100D));
        return snapshot;
    }

    private double currentHeapUsageRatio() {
        Runtime runtime = Runtime.getRuntime();
        long max = runtime.maxMemory();
        if (max <= 0L) {
            return 0D;
        }
        long used = Math.max(0L, runtime.totalMemory() - runtime.freeMemory());
        return Math.min(1D, (double) used / (double) max);
    }

    private double normalizeThreshold(double value, double fallback) {
        if (Double.isNaN(value) || Double.isInfinite(value) || value <= 0D || value > 1D) {
            return fallback;
        }
        return value;
    }
}
