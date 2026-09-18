package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.component.ComponentScanResult;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.ScanScopeSnapshot;
import lombok.Builder;
import lombok.Value;

import java.util.LinkedHashMap;
import java.util.Map;

@Value
@Builder
public class ScanResultSnapshot {

    Long taskId;
    Long projectId;
    String effectiveMode;
    Long baselineTaskId;
    boolean identicalReplay;
    boolean incremental;
    int engineRuleGroupCount;
    int engineFindingCount;
    long storedSastCount;
    long storedComponentCount;
    long storedComponentVulnerabilityCount;
    String componentScanStatus;
    boolean componentScanEnabled;
    String reason;
    String scopeFingerprint;
    int removedCount;

    public static ScanResultSnapshot from(ScanExecutionContext ctx,
                                          IncrementalScanPlan plan,
                                          ComponentScanResult componentScanResult,
                                          int engineRuleGroupCount,
                                          int engineFindingCount,
                                          long storedSastCount,
                                          long storedComponentCount,
                                          long storedComponentVulnerabilityCount) {
        return from(ctx, plan, componentScanResult, engineRuleGroupCount, engineFindingCount,
                storedSastCount, storedComponentCount, storedComponentVulnerabilityCount, 0);
    }

    public static ScanResultSnapshot from(ScanExecutionContext ctx,
                                          IncrementalScanPlan plan,
                                          ComponentScanResult componentScanResult,
                                          int engineRuleGroupCount,
                                          int engineFindingCount,
                                          long storedSastCount,
                                          long storedComponentCount,
                                          long storedComponentVulnerabilityCount,
                                          int removedCount) {
        return ScanResultSnapshot.builder()
                .taskId(ctx != null ? ctx.getTaskId() : null)
                .projectId(ctx != null ? ctx.getProjectId() : null)
                .effectiveMode(plan != null && plan.getMode() != null ? plan.getMode().name() : null)
                .baselineTaskId(plan != null ? plan.getBaselineTaskId() : null)
                .identicalReplay(plan != null && plan.isIdenticalReplay())
                .incremental(plan != null && plan.isIncremental())
                .engineRuleGroupCount(engineRuleGroupCount)
                .engineFindingCount(engineFindingCount)
                .storedSastCount(storedSastCount)
                .storedComponentCount(storedComponentCount)
                .storedComponentVulnerabilityCount(storedComponentVulnerabilityCount)
                .componentScanStatus(componentScanResult != null ? componentScanResult.getStatus() : null)
                .componentScanEnabled(componentScanResult != null)
                .reason(plan != null ? plan.getReason() : null)
                .scopeFingerprint(resolveScopeFingerprint(ctx))
                .removedCount(removedCount)
                .build();
    }

    public Map<String, Object> toSummaryMap() {
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("taskId", taskId);
        summary.put("projectId", projectId);
        summary.put("effectiveMode", effectiveMode);
        summary.put("fallbackReason", "FULL".equals(effectiveMode) ? reason : null);
        summary.put("baselineTaskId", baselineTaskId);
        summary.put("identicalReplay", identicalReplay);
        summary.put("incremental", incremental);
        summary.put("engineRuleGroupCount", engineRuleGroupCount);
        summary.put("engineFindingCount", engineFindingCount);
        summary.put("storedSastCount", storedSastCount);
        summary.put("storedComponentCount", storedComponentCount);
        summary.put("storedComponentVulnerabilityCount", storedComponentVulnerabilityCount);
        summary.put("storedTotalCount", storedSastCount + storedComponentVulnerabilityCount);
        summary.put("componentScanStatus", componentScanStatus);
        summary.put("componentScanEnabled", componentScanEnabled);
        summary.put("reason", reason);
        summary.put("scopeFingerprint", scopeFingerprint);
        summary.put("removedCount", Integer.valueOf(removedCount));
        return summary;
    }

    private static String resolveScopeFingerprint(ScanExecutionContext ctx) {
        ScanScopeSnapshot snapshot = ctx != null ? ctx.getScanScopeSnapshot() : null;
        return snapshot != null ? snapshot.getFingerprint() : null;
    }
}
