package com.codeaudit.code_audit_backend.audit.ai.plan;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanService;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import lombok.extern.slf4j.Slf4j;

import java.util.ArrayList;
import java.util.List;

/**
 * S6/TODO-074 深接线：批次计划协调器——auditBatch 的计划驱动薄层（每批一实例）。
 * <p>
 * 开关关闭时全方法零操作（现状等价）；plan-mode=SAST_ONLY 时计划单元与缺陷清单 1:1
 * （全部 mandatory），每个派发的缺陷处置后即推进状态——批末守门恒过，行为与现状等价；
 * STRUCTURED 模式额外并入 ENTRYPOINT 等非 SAST 单元（auditOne 消费改造随 scope_audit
 * 场景后续 PR，本层先落 SAST 通道 + 守门）。
 */
@Slf4j
public class AuditBatchPlanCoordinator {

    private final AuditPlanService planService;
    private final boolean enabled;
    private final String mode;
    private final Long projectId;
    private final String scene;
    private Long planId;

    public AuditBatchPlanCoordinator(AuditPlanService planService, boolean enabled, String mode,
                                     Long projectId, String scene) {
        this.planService = planService;
        this.enabled = enabled && planService != null;
        this.mode = mode;
        this.projectId = projectId;
        this.scene = scene;
    }

    public boolean active() {
        return enabled && planId != null;
    }

    public Long planId() {
        return planId;
    }

    /** 批开始：loadOrMerge（沿用未完结计划合并新 mandatory 单元）。 */
    public void begin(List<VulnerabilityDTO> defects) {
        if (!enabled) {
            return;
        }
        try {
            List<AuditPlanUnit> sastUnits = new ArrayList<AuditPlanUnit>();
            if (defects != null) {
                for (VulnerabilityDTO defect : defects) {
                    if (defect == null || defect.getId() == null) {
                        continue;
                    }
                    List<String> evidence = new ArrayList<String>();
                    evidence.add("finding:" + defect.getId());
                    sastUnits.add(AuditPlanUnit.of("vuln:" + defect.getId(),
                            com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin.SAST_FINDING,
                            severityPriority(defect), evidence));
                }
            }
            this.planId = planService.beginOrMerge(projectId, scene, mode, sastUnits);
        } catch (Exception e) {
            log.warn("审计计划构建失败（批次退化为无计划模式）projectId={}: {}", projectId, e.getMessage());
            this.planId = null;
        }
    }

    /** 单个缺陷处置完成（skipped 也算处置——INV-1 的「处置」含跳过留痕）。 */
    public void onDefectDone(Long defectId, boolean skipped) {
        if (!active() || defectId == null) {
            return;
        }
        try {
            planService.markUnit(planId, "vuln:" + defectId,
                    skipped ? AuditPlanUnit.UnitStatus.SKIPPED : AuditPlanUnit.UnitStatus.AUDITED);
        } catch (Exception e) {
            log.warn("计划单元状态推进失败 planId={} defectId={}: {}", planId, defectId, e.getMessage());
        }
    }

    /**
     * INV-1 批末守门：mandatory 缺处置清单（空=通过）。SAST_ONLY 下单元与派发清单 1:1，
     * 全部处置后恒空——兼容模式与现状等价由构造保证。
     */
    public List<String> gateMissing() {
        if (!active()) {
            return new ArrayList<String>();
        }
        try {
            return planService.mandatoryMissing(planId);
        } catch (Exception e) {
            log.warn("批末守门查询失败（放行）planId={}: {}", planId, e.getMessage());
            return new ArrayList<String>();
        }
    }

    /** 批完结（计划置 COMPLETED）。 */
    public void complete() {
        if (!active()) {
            return;
        }
        try {
            planService.complete(planId);
        } catch (Exception e) {
            log.warn("计划完结失败 planId={}: {}", planId, e.getMessage());
        }
    }

    private static double severityPriority(VulnerabilityDTO defect) {
        String severity = defect.getSeverity() == null ? "" : defect.getSeverity().toUpperCase();
        if (severity.contains("CRIT") || severity.contains("HIGH")) {
            return 0.9;
        }
        if (severity.contains("MED")) {
            return 0.6;
        }
        return 0.4;
    }
}
