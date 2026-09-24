package com.codeaudit.code_audit_backend.analysis.plan;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * S7/TODO-075：覆盖台账（INV-6）——「LLM 审计过」从不可证伪宣称变成可查询事实。
 * 三时点记账（派发/终态/跳过）；跳过必须带原因（响亮失败）；
 * mandatory 单元不受预算降档（预算触顶只能 SKIPPED 非 mandatory 或显式暴露批失败）。
 */
@Data
public class CoverageLedger {

    public enum EntryStatus { PENDING, DISPATCHED, AUDITED, SKIPPED }

    public enum SkipReason {
        BUDGET_SAMPLE_UNSELECTED,
        BUDGET_DIFF_ONLY,
        CONTEXT_OVERFLOW,
        ENGINE_ERROR,
        SUPERSET_VIOLATION_HOLD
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

    private final List<Entry> entries = new ArrayList<Entry>();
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

    /** 预算护栏：已用 token 超 batch 预算且单元非 mandatory → 允许 SKIPPED(BUDGET_*)。 */
    public boolean budgetExhausted(String unitKey, boolean mandatory) {
        if (mandatory) {
            return false;
        }
        long used = 0;
        for (Entry entry : entries) {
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
        for (Entry entry : entries) {
            if (entry.getStatus() == EntryStatus.AUDITED || entry.getStatus() == EntryStatus.SKIPPED) {
                done++;
            }
        }
        return (double) done / entries.size();
    }

    public int countBySkipReason(SkipReason reason) {
        int count = 0;
        for (Entry entry : entries) {
            if (entry.getStatus() == EntryStatus.SKIPPED && entry.getSkipReason() == reason) {
                count++;
            }
        }
        return count;
    }

    private Entry findOrCreate(String unitKey, boolean mandatory) {
        Entry entry = find(unitKey);
        if (entry == null) {
            entry = new Entry();
            entry.setUnitKey(unitKey);
            entries.add(entry);
        }
        if (mandatory) {
            entry.setMandatory(true);
        }
        return entry;
    }

    private Entry find(String unitKey) {
        for (Entry entry : entries) {
            if (entry.getUnitKey().equals(unitKey)) {
                return entry;
            }
        }
        return null;
    }
}
