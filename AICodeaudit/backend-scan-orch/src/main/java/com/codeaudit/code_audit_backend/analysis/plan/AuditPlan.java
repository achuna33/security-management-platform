package com.codeaudit.code_audit_backend.analysis.plan;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * S6/TODO-074：审计计划（批）——范围定义权从 SAST findings 移交后的载体。
 * 幂等：同输入重生成 unitKey 稳定；truncated 如实标注（护栏 plan-max-units）。
 */
@Data
public class AuditPlan {

    private Long projectId;
    private String scene;
    /** SAST_ONLY = 兼容模式（行为等价现状）；STRUCTURED = 六源合成。 */
    private String mode;

    private List<AuditPlanUnit> units = new ArrayList<AuditPlanUnit>();

    private int totalBeforeCap;
    private boolean truncated;

    public int mandatoryCount() {
        int count = 0;
        for (AuditPlanUnit unit : units) {
            if (unit.isMandatory()) {
                count++;
            }
        }
        return count;
    }

    public int originTypeCount() {
        List<AuditPlanOrigin> seen = new ArrayList<AuditPlanOrigin>();
        for (AuditPlanUnit unit : units) {
            for (AuditPlanOrigin origin : unit.getOrigins()) {
                if (!seen.contains(origin)) {
                    seen.add(origin);
                }
            }
        }
        return seen.size();
    }

    /** INV-1 批末守门：mandatory 单元处置率（1.0 才允许关批）。 */
    public double mandatoryDispositionRate() {
        int total = 0;
        int audited = 0;
        for (AuditPlanUnit unit : units) {
            if (unit.isMandatory()) {
                total++;
                if (unit.getStatus() == AuditPlanUnit.UnitStatus.AUDITED
                        || unit.getStatus() == AuditPlanUnit.UnitStatus.SKIPPED) {
                    audited++;
                }
            }
        }
        return total == 0 ? 1.0 : (double) audited / total;
    }
}
