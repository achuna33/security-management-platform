package com.codeaudit.code_audit_backend.analysis.plan;

import lombok.Data;

import java.util.List;


/**
 * S7/TODO-075：覆盖台账（INV-6）——「LLM 审计过」从不可证伪宣称变成可查询事实。
 * 三时点记账（派发/终态/跳过）；跳过必须带原因（响亮失败）；
 * mandatory 单元不受预算降档（预算触顶只能 SKIPPED 非 mandatory 或显式暴露批失败）。
 * <p>
 * 线程安全（2026-11 修复）：批量派发是多 worker 并发记账（dispatchOneTarget、组成员
 * 回收、费用熔断短路同刻互踩），entries 原为裸 ArrayList，find() 遍历与 findOrCreate()
 * 的 add 并发互踩抛 CME（message=null），曾在 budgetTripOneTarget 打断 markUnit 推进，
 * 计划单元滞留 PENDING 致 INV-1 批末守门误杀整批。改 ConcurrentHashMap：computeIfAbsent
 * 原子建账，顺带消灭并发下同 unitKey 重复条目；Entry 字段更新仍非原子（与原语义一致，
 * 仅用于批末汇总，可容忍瞬时不一致）。
 */
@Data
public class CoverageLedger {

    public enum EntryStatus { PENDING, DISPATCHED, AUDITED, SKIPPED }

    public enum SkipReason {
        BUDGET_SAMPLE_UNSELECTED,
        BUDGET_DIFF_ONLY,
        CONTEXT_OVERFLOW,
        ENGINE_ERROR,
        SUPERSET_VIOLATION_HOLD,
        /** 范围审计（scope）单元批次预算耗尽未派发。 */
        SCOPE_BUDGET
    }

    @Data
    public static class Entry {
        private String unitKey;
        private boolean mandatory;
        private AuditPlanUnit.DepthSuggestion depth;
        private EntryStatus status = EntryStatus.PENDING;
        private SkipReason skipReason;
        private String depthReason;
        private long tokensIn;
        private long tokensOut;
        private int llmCalls;
        private int toolCalls;
        private long durationMs;
    }

    /** unitKey → 台账条目；ConcurrentHashMap 见类注释（并发记账线程安全）。 */
    private final java.util.concurrent.ConcurrentHashMap<String, Entry> entries =
            new java.util.concurrent.ConcurrentHashMap<String, Entry>();
    private long batchTokenBudget;

    public Entry recordDispatch(String unitKey, boolean mandatory, AuditPlanUnit.DepthSuggestion depth) {
        Entry entry = findOrCreate(unitKey, mandatory);
        entry.setStatus(EntryStatus.DISPATCHED);
        entry.setDepth(depth);
        return entry;
    }

    public Entry recordAudited(String unitKey, long tokensIn, long tokensOut,
                               int llmCalls, int toolCalls, long durationMs) {
        Entry entry = findOrCreate(unitKey, false);
        entry.setStatus(EntryStatus.AUDITED);
        entry.setTokensIn(tokensIn);
        entry.setTokensOut(tokensOut);
        entry.setLlmCalls(llmCalls);
        entry.setToolCalls(toolCalls);
        entry.setDurationMs(durationMs);
        return entry;
    }

    /** 跳过必须带原因；mandatory 单元不允许 SKIPPED（预算义务优先——抛出响亮失败）。 */
    public Entry recordSkipped(String unitKey, boolean mandatory, SkipReason reason) {
        if (mandatory) {
            throw new IllegalStateException("mandatory 单元不可跳过（INV-1）: " + unitKey);
        }
        Entry entry = findOrCreate(unitKey, false);
        entry.setStatus(EntryStatus.SKIPPED);
        entry.setSkipReason(reason);
        return entry;
    }

    /**
     * S7：失败/预算跳过的台账记账（不抛版）——mandatory 单元不进 SKIPPED 统计，
     * 其失败由 INV-1 批末守门响亮暴露（plan 单元保持非终态），双闸门不互相稀释。
     */
    public void recordSkippedIfNonMandatory(String unitKey, boolean mandatory, SkipReason reason) {
        if (mandatory) {
            return;
        }
        recordSkipped(unitKey, false, reason);
    }

    /** 跳过原因分布（批末覆盖报告字段）。 */
    public java.util.Map<String, Integer> skipReasonSummary() {
        java.util.Map<String, Integer> summary = new java.util.LinkedHashMap<String, Integer>();
        for (SkipReason reason : SkipReason.values()) {
            int count = countBySkipReason(reason);
            if (count > 0) {
                summary.put(reason.name(), Integer.valueOf(count));
            }
        }
        return summary;
    }

    /** 成本汇总（批末覆盖报告字段；token 记账随 S9 观测缝补齐）。 */
    public java.util.Map<String, Long> costSummary() {
        long llmCalls = 0;
        long toolCalls = 0;
        long durationMs = 0;
        for (Entry entry : entries.values()) {
            llmCalls += entry.getLlmCalls();
            toolCalls += entry.getToolCalls();
            durationMs += entry.getDurationMs();
        }
        long tokensIn = 0;
        long tokensOut = 0;
        for (Entry entry : entries.values()) {
            tokensIn += entry.getTokensIn();
            tokensOut += entry.getTokensOut();
        }
        java.util.Map<String, Long> summary = new java.util.LinkedHashMap<String, Long>();
        summary.put("llmCalls", Long.valueOf(llmCalls));
        summary.put("toolCalls", Long.valueOf(toolCalls));
        summary.put("durationMs", Long.valueOf(durationMs));
        summary.put("tokensIn", Long.valueOf(tokensIn));
        summary.put("tokensOut", Long.valueOf(tokensOut));
        return summary;
    }

    /** 预算护栏：已用 token 超 batch 预算且单元非 mandatory → 允许 SKIPPED(BUDGET_*)。 */
    public boolean budgetExhausted(String unitKey, boolean mandatory) {
        if (mandatory) {
            return false;
        }
        long used = 0;
        for (Entry entry : entries.values()) {
            used += entry.getTokensIn() + entry.getTokensOut();
        }
        return batchTokenBudget > 0 && used >= batchTokenBudget;
    }

    /** 台账完整性（INV-6 验收）：单元 100% 有条目且终态明确。 */
    public boolean isCompleteOver(List<String> unitKeys) {
        for (String unitKey : unitKeys) {
            Entry entry = find(unitKey);
            if (entry == null || entry.getStatus() == EntryStatus.PENDING
                    || entry.getStatus() == EntryStatus.DISPATCHED) {
                return false;
            }
        }
        return true;
    }

    public double coverageRate() {
        if (entries.isEmpty()) {
            return 0;
        }
        int done = 0;
        for (Entry entry : entries.values()) {
            if (entry.getStatus() == EntryStatus.AUDITED || entry.getStatus() == EntryStatus.SKIPPED) {
                done++;
            }
        }
        return (double) done / entries.size();
    }

    public int countBySkipReason(SkipReason reason) {
        int count = 0;
        for (Entry entry : entries.values()) {
            if (entry.getStatus() == EntryStatus.SKIPPED && entry.getSkipReason() == reason) {
                count++;
            }
        }
        return count;
    }

    private Entry findOrCreate(String unitKey, boolean mandatory) {
        Entry entry = entries.computeIfAbsent(unitKey, key -> {
            Entry created = new Entry();
            created.setUnitKey(key);
            return created;
        });
        if (mandatory) {
            entry.setMandatory(true);
        }
        return entry;
    }

    private Entry find(String unitKey) {
        return entries.get(unitKey);
    }
}
