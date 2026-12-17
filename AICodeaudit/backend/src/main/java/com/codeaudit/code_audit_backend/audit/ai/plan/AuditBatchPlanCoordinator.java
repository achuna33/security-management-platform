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
    /** S7/TODO-075：覆盖台账（三时点记账；开关关闭时零记账）。 */
    private final com.codeaudit.code_audit_backend.analysis.plan.CoverageLedger ledger =
            new com.codeaudit.code_audit_backend.analysis.plan.CoverageLedger();

    /**
     * 同一计划上在跑的批次（计划 id → 各批协调器）。并发的审计共用一份未完结计划（beginOrMerge 合并单元），
     * 批末守门据此把「别的批次正在处理、且不在本批清单里」的单元从本批的缺处置清单中排除：先结束的一方
     * 不替还在跑的一方挨「必检项未完成」，那些单元由所属批次在自己的批末守门；最后结束的一方守的是整份计划。
     */
    private static final java.util.concurrent.ConcurrentMap<Long, java.util.Set<AuditBatchPlanCoordinator>> ACTIVE_BATCHES =
            new java.util.concurrent.ConcurrentHashMap<Long, java.util.Set<AuditBatchPlanCoordinator>>();
    /** 在跑登记的保活时长：这么久没有任何单元活动（派发/处置）的登记按持有方已异常退出处理，不再替它让位。 */
    static final long ACTIVE_STALE_NANOS = java.util.concurrent.TimeUnit.MINUTES.toNanos(60);

    /** 本批登记进计划的单元键（begin 的缺陷清单 + 派发的 scope 单元）；读写持 this 锁。 */
    private final java.util.Set<String> ownedUnits = new java.util.HashSet<String>();
    private volatile long lastActiveNanos;
    private final java.util.function.LongSupplier nanoClock;

    public AuditBatchPlanCoordinator(AuditPlanService planService, boolean enabled, String mode,
                                     Long projectId, String scene) {
        this(planService, enabled, mode, projectId, scene, System::nanoTime);
    }

    /** 时钟可注入（单测推进时间验证登记超时）。 */
    AuditBatchPlanCoordinator(AuditPlanService planService, boolean enabled, String mode,
                              Long projectId, String scene, java.util.function.LongSupplier nanoClock) {
        this.planService = planService;
        this.enabled = enabled && planService != null;
        this.mode = mode;
        this.projectId = projectId;
        this.scene = scene;
        this.nanoClock = nanoClock;
    }

    public boolean active() {
        return enabled && planId != null;
    }

    public Long planId() {
        return planId;
    }

    /** 批开始（SAST_ONLY / 基础版）。 */
    public void begin(List<VulnerabilityDTO> defects) {
        begin(defects, null, null);
    }

    /**
     * S6 批开始（全量源版）：SAST 必选 + projectDir（HIGH_RISK 源）+
     * diffFiles（INCREMENTAL_DIFF 源）→ beginOrMerge 六源合成。
     */
    public void begin(List<VulnerabilityDTO> defects, String projectDir,
                      java.util.List<String> diffFiles) {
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
                    // TODO-161/A3 来源分类：discoverySource=LLM 的巡检发现记 LLM_FINDING
                    // （非 mandatory，复核策略随 A5 接入）；SAST/HYBRID/空 一律 SAST_FINDING
                    // （mandatory——HYBRID 主行承载 SAST 证据锚点，INV-1 义务不被稀释）。
                    // 派发清单不变（两类单元照样审计），SAST_ONLY 等价性不受影响。
                    String discoverySource = defect.getDiscoverySource() == null ? ""
                            : defect.getDiscoverySource().trim().toUpperCase(java.util.Locale.ROOT);
                    com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin origin =
                            "LLM".equals(discoverySource)
                                    ? com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin.LLM_FINDING
                                    : com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin.SAST_FINDING;
                    sastUnits.add(AuditPlanUnit.of("vuln:" + defect.getId(),
                            origin, severityPriority(defect), evidence));
                }
            }
            this.planId = planService.beginOrMerge(projectId, scene, mode, sastUnits, projectDir, diffFiles);
            register(defects);
        } catch (Exception e) {
            log.warn("审计计划构建失败（批次退化为无计划模式）projectId={}: {}", projectId, e.getMessage());
            this.planId = null;
        }
    }

    /** 登记本批在计划上的单元并挂到在跑表（计划构建失败时 planId 为空，不登记）。 */
    private void register(List<VulnerabilityDTO> defects) {
        if (planId == null) {
            return;
        }
        java.util.Set<String> units = new java.util.HashSet<String>();
        if (defects != null) {
            for (VulnerabilityDTO defect : defects) {
                if (defect != null && defect.getId() != null) {
                    units.add("vuln:" + defect.getId());
                }
            }
        }
        synchronized (this) {
            ownedUnits.clear();
            ownedUnits.addAll(units);
        }
        touch();
        java.util.Set<AuditBatchPlanCoordinator> active = ACTIVE_BATCHES.get(planId);
        if (active == null) {
            ACTIVE_BATCHES.putIfAbsent(planId, java.util.Collections.newSetFromMap(
                    new java.util.concurrent.ConcurrentHashMap<AuditBatchPlanCoordinator, Boolean>()));
            active = ACTIVE_BATCHES.get(planId);
        }
        active.add(this);
    }

    private void touch() {
        lastActiveNanos = nanoClock.getAsLong();
    }

    /** 派发时点（S7 台账三时点之一；开关关闭零记账——现状等价）。 */
    public void onDefectDispatch(Long defectId) {
        if (defectId == null || !enabled) {
            return;
        }
        touch();
        ledger.recordDispatch("vuln:" + defectId, true, AuditPlanUnit.DepthSuggestion.DEEP);
    }

    // ───────────── scope 通道（非 SAST 计划单元派发，WI-4 接线） ─────────────

    /** 待派发非 SAST 单元（ENTRYPOINT 优先；计划未激活/查询失败返回空——批次不因此失败）。 */
    public List<com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity> pendingScopeUnits(int limit) {
        if (!active()) {
            return new ArrayList<com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity>();
        }
        try {
            return planService.pendingScopeUnits(planId, limit);
        } catch (Exception e) {
            log.warn("scope 单元查询失败（跳过范围审计）planId={}: {}", planId, e.getMessage());
            return new ArrayList<com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity>();
        }
    }

    /** scope 单元派发时点：计划置 DISPATCHED（失败保持 PENDING 交守门暴露）。 */
    public void onScopeDispatch(String unitKey) {
        if (unitKey == null || !active()) {
            return;
        }
        touch();
        synchronized (this) {
            ownedUnits.add(unitKey);
        }
        ledger.recordDispatch(unitKey, false, AuditPlanUnit.DepthSuggestion.DEEP);
        try {
            planService.markUnit(planId, unitKey, AuditPlanUnit.UnitStatus.DISPATCHED);
        } catch (Exception e) {
            log.warn("scope 单元 DISPATCHED 推进失败 planId={} unit={}: {}", planId, unitKey, e.getMessage());
        }
    }

    /** scope 单元处置完成（预算跳过/失败同记台账——非 mandatory 不影响 INV-1 守门）。 */
    public void onScopeDone(String unitKey, boolean skipped, boolean failed, int llmCalls,
                            long durationMs, long tokensIn, long tokensOut) {
        if (unitKey == null || !enabled) {
            return;
        }
        touch();
        if (failed) {
            ledger.recordSkippedIfNonMandatory(unitKey, false,
                    com.codeaudit.code_audit_backend.analysis.plan.CoverageLedger.SkipReason.ENGINE_ERROR);
            return;
        }
        if (skipped) {
            ledger.recordSkippedIfNonMandatory(unitKey, false,
                    com.codeaudit.code_audit_backend.analysis.plan.CoverageLedger.SkipReason.SCOPE_BUDGET);
            if (active()) {
                try {
                    planService.markUnit(planId, unitKey, AuditPlanUnit.UnitStatus.SKIPPED);
                } catch (Exception e) {
                    log.warn("scope 单元 SKIPPED 推进失败 planId={} unit={}: {}", planId, unitKey, e.getMessage());
                }
            }
            return;
        }
        ledger.recordAudited(unitKey, tokensIn, tokensOut, llmCalls, 0, durationMs);
        if (active()) {
            try {
                planService.markUnit(planId, unitKey, AuditPlanUnit.UnitStatus.AUDITED);
            } catch (Exception e) {
                log.warn("scope 单元 AUDITED 推进失败 planId={} unit={}: {}", planId, unitKey, e.getMessage());
            }
        }
    }

    /**
     * 单个缺陷处置完成（skipped 也算处置——INV-1 的「处置」含跳过留痕）。
     * failed 的缺陷不推进计划单元（保持非终态交 INV-1 守门响亮暴露），台账记 ENGINE_ERROR
     * 仅对非 mandatory（SAST 单元全 mandatory → 只进守门统计，双闸门不稀释）。
     */
    public void onDefectDone(Long defectId, boolean skipped) {
        onDefectDone(defectId, skipped, false, 0, 0L);
    }

    public void onDefectDone(Long defectId, boolean skipped, boolean failed, int llmCalls, long durationMs) {
        onDefectDone(defectId, skipped, failed, llmCalls, durationMs, 0, 0);
    }

    /** S7 token 级成本记账：tokensIn/tokensOut 传入台账（覆盖报告 cost 出真值）。 */
    public void onDefectDone(Long defectId, boolean skipped, boolean failed, int llmCalls, long durationMs,
                             long tokensIn, long tokensOut) {
        if (defectId == null || !enabled) {
            return;
        }
        touch();
        String unitKey = "vuln:" + defectId;
        if (failed) {
            ledger.recordSkippedIfNonMandatory(unitKey, true,
                    com.codeaudit.code_audit_backend.analysis.plan.CoverageLedger.SkipReason.ENGINE_ERROR);
            return;
        }
        ledger.recordAudited(unitKey, tokensIn, tokensOut, llmCalls, 0, durationMs);
        if (!active()) {
            return;
        }
        try {
            planService.markUnit(planId, unitKey,
                    skipped ? AuditPlanUnit.UnitStatus.SKIPPED : AuditPlanUnit.UnitStatus.AUDITED);
        } catch (Exception e) {
            log.warn("计划单元状态推进失败 planId={} defectId={}: {}", planId, defectId, e.getMessage());
        }
    }

    /**
     * S7 批末覆盖报告——{coverageRate, audited, skipped, pending, dispatched,
     * skipReasons{原因:数}, cost{llmCalls,toolCalls,durationMs}}；token 记账随 S9 观测缝。
     */
    public java.util.Map<String, Object> coverageReport() {
        java.util.Map<String, Object> report = new java.util.LinkedHashMap<String, Object>();
        report.put("coverageRate", Double.valueOf(ledger.coverageRate()));
        report.put("skipReasons", ledger.skipReasonSummary());
        report.put("cost", ledger.costSummary());
        report.put("completeOverEntries", Boolean.valueOf(ledger.isCompleteOver(
                new java.util.ArrayList<String>(ledgerUnitKeys()))));
        return report;
    }

    private java.util.Set<String> ledgerUnitKeys() {
        java.util.Set<String> keys = new java.util.LinkedHashSet<String>();
        keys.addAll(ledger.getEntries().keySet());
        return keys;
    }

    /**
     * INV-1 批末守门：mandatory 缺处置清单（空=通过）。SAST_ONLY 下单元与派发清单 1:1，
     * 全部处置后恒空——兼容模式与现状等价由构造保证。别的在跑批次正在处理、且不在本批清单里的单元不计。
     */
    public List<String> gateMissing() {
        if (!active()) {
            return new ArrayList<String>();
        }
        List<String> missing;
        try {
            missing = planService.mandatoryMissing(planId);
        } catch (Exception e) {
            log.warn("批末守门查询失败（状态未知）planId={}: {}", planId, e.getMessage());
            return java.util.Collections.singletonList("GATE_UNKNOWN");
        }
        return excludeOthersInFlight(missing);
    }

    /**
     * 本批清单里的单元不排除：两个批次的清单可以有交集（批次把正被点名审计的缺陷按「处理中」跳过，
     * 但它仍在批次清单里），谁的清单里有谁负责。只排除「别的批次登记了、本批没登记」的单元。
     */
    private List<String> excludeOthersInFlight(List<String> missing) {
        if (missing.isEmpty()) {
            return missing;
        }
        java.util.Set<String> others = othersOwnedUnits();
        if (others == null) {
            return missing;
        }
        List<String> own = new ArrayList<String>();
        synchronized (this) {
            for (String unit : missing) {
                if (ownedUnits.contains(unit) || !others.contains(unit)) {
                    own.add(unit);
                }
            }
        }
        return own;
    }

    /** 计划上别的在跑批次登记的单元并集；没有别的批次时返回 null。顺带清掉超时未活动的登记。 */
    private java.util.Set<String> othersOwnedUnits() {
        java.util.Set<AuditBatchPlanCoordinator> active = ACTIVE_BATCHES.get(planId);
        if (active == null) {
            return null;
        }
        long now = nanoClock.getAsLong();
        java.util.Set<String> others = null;
        for (AuditBatchPlanCoordinator other : active) {
            if (other == this) {
                continue;
            }
            if (now - other.lastActiveNanos > ACTIVE_STALE_NANOS) {
                active.remove(other);
                continue;
            }
            synchronized (other) {
                if (!other.ownedUnits.isEmpty()) {
                    if (others == null) {
                        others = new java.util.HashSet<String>();
                    }
                    others.addAll(other.ownedUnits);
                }
            }
        }
        return others;
    }

    /**
     * 批完结（计划置 COMPLETED）。计划上还有别的批次在跑时让位：本批守门时排除了它们的单元，此刻收口会把
     * 一份还有未完成必检项的计划标成完结——由最后结束的批次收口（它守的是整份计划）。
     * 无论是否收口，本批到此结束，撤销在跑登记。
     */
    public void complete() {
        try {
            if (!active() || othersOwnedUnits() != null) {
                return;
            }
            try {
                planService.complete(planId);
            } catch (Exception e) {
                log.warn("计划完结失败 planId={}: {}", planId, e.getMessage());
            }
        } finally {
            release();
        }
    }

    /**
     * 本批结束，撤销在跑登记（幂等）。批次的每条退出路径都要调用：登记不撤，别的批次会一直替它让位，
     * 计划也迟迟不收口（只在保活超时后才自愈）。
     */
    public void release() {
        final Long plan = planId;
        if (plan == null) {
            return;
        }
        ACTIVE_BATCHES.compute(plan, (key, active) -> {
            if (active == null) {
                return null;
            }
            active.remove(AuditBatchPlanCoordinator.this);
            return active.isEmpty() ? null : active;
        });
    }

    /** 单测隔离：清空在跑登记表。 */
    static void resetActiveBatchesForTest() {
        ACTIVE_BATCHES.clear();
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
