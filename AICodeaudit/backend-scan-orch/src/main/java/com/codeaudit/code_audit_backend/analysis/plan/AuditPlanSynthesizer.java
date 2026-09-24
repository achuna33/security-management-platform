package com.codeaudit.code_audit_backend.analysis.plan;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * S6/TODO-074：计划合成器——多源单元去重归并（origins 多源并记、mandatory 传染、
 * priority 取最大）、priority 排序、plan-max-units 护栏截断（truncated 如实标注）、
 * 幂等（同输入 unitKey 稳定）。默认护栏 3000（对齐方案 §4.2）。
 */
public final class AuditPlanSynthesizer {

    public static final int DEFAULT_MAX_UNITS = 3000;

    private AuditPlanSynthesizer() {
    }

    public static AuditPlan synthesize(Long projectId, String scene, String mode,
                                       List<AuditPlanUnit> sourceUnits, int maxUnits) {
        AuditPlan plan = new AuditPlan();
        plan.setProjectId(projectId);
        plan.setScene(scene);
        plan.setMode(mode);
        if (sourceUnits == null || sourceUnits.isEmpty()) {
            return plan;
        }
        int cap = maxUnits > 0 ? maxUnits : DEFAULT_MAX_UNITS;

        // 1) unitKey 去重归并（保持首现顺序 → 幂等）
        Map<String, AuditPlanUnit> merged = new LinkedHashMap<String, AuditPlanUnit>();
        for (AuditPlanUnit unit : sourceUnits) {
            if (unit == null || unit.getUnitKey() == null || unit.getUnitKey().trim().isEmpty()) {
                continue;
            }
            AuditPlanUnit existing = merged.get(unit.getUnitKey());
            if (existing == null) {
                merged.put(unit.getUnitKey(), unit);
            } else {
                mergeInto(existing, unit);
            }
        }
        plan.setTotalBeforeCap(merged.size());

        // 2) priority 降序、unitKey 字典序（全序确定 → 幂等）；截断保留 mandatory 优先不被挤掉
        List<AuditPlanUnit> ordered = new ArrayList<AuditPlanUnit>(merged.values());
        ordered.sort(new Comparator<AuditPlanUnit>() {
            @Override
            public int compare(AuditPlanUnit a, AuditPlanUnit b) {
                // mandatory 优先保留在前（截断不丢 INV-1 义务）
                int byMandatory = Boolean.compare(b.isMandatory(), a.isMandatory());
                if (byMandatory != 0) {
                    return byMandatory;
                }
                int byPriority = Double.compare(b.getPriority(), a.getPriority());
                if (byPriority != 0) {
                    return byPriority;
                }
                return a.getUnitKey().compareTo(b.getUnitKey());
            }
        });
        if (ordered.size() > cap) {
            plan.setTruncated(true);
            ordered = new ArrayList<AuditPlanUnit>(ordered.subList(0, cap));
        }
        plan.setUnits(ordered);
        return plan;
    }

    private static void mergeInto(AuditPlanUnit target, AuditPlanUnit incoming) {
        for (AuditPlanOrigin origin : incoming.getOrigins()) {
            if (!target.getOrigins().contains(origin)) {
                target.getOrigins().add(origin);
            }
        }
        // mandatory 传染：任一来源是 SAST_FINDING 即强制处置
        if (incoming.isMandatory()) {
            target.setMandatory(true);
        }
        if (incoming.getPriority() > target.getPriority()) {
            target.setPriority(incoming.getPriority());
        }
        for (String ref : incoming.getEvidenceRefs()) {
            if (!target.getEvidenceRefs().contains(ref)) {
                target.getEvidenceRefs().add(ref);
            }
        }
        // 深度建议合并：非 DIFF 来源覆盖 DIFF（覆盖面大的建议胜出）
        if (incoming.getDepthSuggestion() != AuditPlanUnit.DepthSuggestion.DIFF_ONLY
                && target.getDepthSuggestion() == AuditPlanUnit.DepthSuggestion.DIFF_ONLY) {
            target.setDepthSuggestion(incoming.getDepthSuggestion());
        }
    }
}
