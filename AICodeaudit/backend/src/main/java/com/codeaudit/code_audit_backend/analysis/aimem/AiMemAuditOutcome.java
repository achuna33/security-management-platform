package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;

import java.util.Map;
import java.util.List;

/**
 * 一次 AI 审计（CLI 或 LLM 路径）的产物：findings + 内部降级标注。
 * degradedReason 现取值：AI_MEM_AGENT_TO_ONESHOT（Pi Agent 空结果回落一次性 prompt）。
 */
public class AiMemAuditOutcome {

    private final List<UnifiedFinding> findings;
    private final String degradedReason;
    private final Map<String, Object> auditSummary;
    private final boolean coverageReported;
    /** Agent 循环实际轮数（TODO-160/BUDGET_TURNS；一次性 prompt 路径为 null）。 */
    private final Integer turnsUsed;

    public AiMemAuditOutcome(List<UnifiedFinding> findings, String degradedReason) {
        this(findings, degradedReason, null, false, null);
    }

    public AiMemAuditOutcome(List<UnifiedFinding> findings, String degradedReason,
                             Map<String, Object> auditSummary) {
        this(findings, degradedReason, auditSummary, true, null);
    }

    public AiMemAuditOutcome(List<UnifiedFinding> findings, String degradedReason,
                             Map<String, Object> auditSummary, Integer turnsUsed) {
        this(findings, degradedReason, auditSummary, true, turnsUsed);
    }

    private AiMemAuditOutcome(List<UnifiedFinding> findings, String degradedReason,
                              Map<String, Object> auditSummary, boolean coverageReported,
                              Integer turnsUsed) {
        this.findings = findings;
        this.degradedReason = degradedReason;
        this.auditSummary = auditSummary;
        this.coverageReported = coverageReported;
        this.turnsUsed = turnsUsed;
    }

    public List<UnifiedFinding> getFindings() {
        return findings;
    }

    public String getDegradedReason() {
        return degradedReason;
    }

    public Map<String, Object> getAuditSummary() {
        return auditSummary;
    }

    public boolean isCoverageReported() {
        return coverageReported;
    }

    public Integer getTurnsUsed() {
        return turnsUsed;
    }
}
