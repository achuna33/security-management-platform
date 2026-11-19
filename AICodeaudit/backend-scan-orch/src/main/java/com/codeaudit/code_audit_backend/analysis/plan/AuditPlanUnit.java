package com.codeaudit.code_audit_backend.analysis.plan;

import lombok.Builder;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * S6/TODO-074：审计计划单元。unitKey = file | file#method | sink-cluster；
 * origins 多源并记（去重归并后仍可追溯全部来源）；mandatory 单元（SAST finding）
 * 无处置意见不得关批（INV-1 批末守门的计划侧前提）。
 */
@Data
@Builder
public class AuditPlanUnit {
    private String unitKey;
    private List<AuditPlanOrigin> origins;
    private boolean mandatory;
    /** 优先级（高在前）：入口曝光/严重度/启发式分值合成。 */
    private double priority;
    private DepthSuggestion depthSuggestion;
    private List<String> evidenceRefs;
    private UnitStatus status;
    private com.codeaudit.code_audit_backend.audit.ai.evidence.AuditScopeDefinition scopeDefinition;

    public enum DepthSuggestion { DEEP, SAMPLE, DIFF_ONLY }

    public enum UnitStatus { PENDING, DISPATCHED, AUDITED, SKIPPED }

    public static AuditPlanUnit of(String unitKey, AuditPlanOrigin origin, double priority,
                                   List<String> evidenceRefs) {
        List<AuditPlanOrigin> origins = new ArrayList<AuditPlanOrigin>();
        origins.add(origin);
        return AuditPlanUnit.builder()
                .unitKey(unitKey)
                .origins(origins)
                .mandatory(origin == AuditPlanOrigin.SAST_FINDING)
                .priority(priority)
                .depthSuggestion(origin == AuditPlanOrigin.INCREMENTAL_DIFF
                        ? DepthSuggestion.DIFF_ONLY : DepthSuggestion.DEEP)
                .evidenceRefs(evidenceRefs == null ? new ArrayList<String>()
                        : new ArrayList<String>(evidenceRefs))
                .status(UnitStatus.PENDING)
                .build();
    }
}
