package com.codeaudit.code_audit_backend.analysis.aimem;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 覆盖口径对齐器验收（TODO-160 / A2）：
 * SkipReason↔bound.reason 映射表、两段式 scope 视图、
 * 出口强制纪律——无 scope 历史数据 displayStatus=UNDECLARED 绝不 COMPLETE。
 */
class CoverageScopeAlignerTest {

    private static Map<String, Object> runSummary(String status, boolean withBound) {
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("status", status);
        Map<String, Object> inventory = new LinkedHashMap<String, Object>();
        inventory.put("filesDiscovered", 1200);
        inventory.put("filesReviewed", 24);
        inventory.put("filesSkipped", 3);
        inventory.put("filesUnread", 1173);
        summary.put("inventory", inventory);
        summary.put("unresolved", java.util.Arrays.asList(new Object(), new Object()));
        if (withBound) {
            Map<String, Object> bound = new LinkedHashMap<String, Object>();
            bound.put("reason", "BUDGET_FILES");
            bound.put("limit", 40);
            bound.put("used", 24);
            bound.put("filesConsidered", 1200L);
            bound.put("filesRead", 24L);
            bound.put("filesSkipped", 3L);
            summary.put("bound", bound);
        }
        return summary;
    }

    @Test
    void skipReasonMappingTable() {
        assertEquals("BUDGET_FILES", CoverageScopeAligner.toBoundReason("BUDGET_SAMPLE_UNSELECTED"));
        assertEquals("BUDGET_TOKENS", CoverageScopeAligner.toBoundReason("CONTEXT_OVERFLOW"));
        // batch-only：增量口径/引擎故障/超集守门是批次侧语义，不强行对位
        assertNull(CoverageScopeAligner.toBoundReason("BUDGET_DIFF_ONLY"));
        assertNull(CoverageScopeAligner.toBoundReason("ENGINE_ERROR"));
        assertNull(CoverageScopeAligner.toBoundReason("SUPERSET_VIOLATION_HOLD"));
        assertNull(CoverageScopeAligner.toBoundReason(null));
        assertNull(CoverageScopeAligner.toBoundReason(""));
    }

    @Test
    void undeclaredHistoryNeverDisplaysComplete() {
        // 出口强制：run scope 缺失（历史数据）→ UNDECLARED，绝不 COMPLETE
        Map<String, Object> view = CoverageScopeAligner.buildScopeView(null, null);
        assertEquals(Boolean.FALSE, view.get("declared"));
        assertEquals("UNDECLARED", view.get("displayStatus"));
        assertTrue(String.valueOf(view.get("note")).contains("未声明覆盖"));

        // 畸形输入（非 Map / 无 status）同样按未声明处理，不抛异常
        assertEquals("UNDECLARED", CoverageScopeAligner.buildScopeView("garbage", null).get("displayStatus"));
        Map<String, Object> noStatus = new LinkedHashMap<String, Object>();
        assertEquals("UNDECLARED", CoverageScopeAligner.buildScopeView(noStatus, null).get("displayStatus"));
    }

    @Test
    void runScopeCarriesBoundAndCounters() {
        Map<String, Object> view = CoverageScopeAligner.buildScopeView(runSummary("PARTIAL", true), null);
        assertEquals(Boolean.TRUE, view.get("declared"));
        assertEquals("PARTIAL", view.get("displayStatus"));
        @SuppressWarnings("unchecked")
        Map<String, Object> run = (Map<String, Object>) view.get("run");
        assertNotNull(run.get("bound"));
        assertEquals(1200, run.get("filesConsidered"));
        assertEquals(24, run.get("filesRead"));
        assertEquals(1173, run.get("filesUnread"));
        assertEquals(2, run.get("unresolvedCount"));
        assertFalse(run.containsKey("boundMissing"));
    }

    @Test
    void legacyPartialWithoutBoundFlagsMissingHonestly() {
        // 协议过渡期旧 PARTIAL 无 bound：不伪造界，显式暴露 boundMissing
        Map<String, Object> view = CoverageScopeAligner.buildScopeView(runSummary("PARTIAL", false), null);
        assertEquals("PARTIAL", view.get("displayStatus"));
        @SuppressWarnings("unchecked")
        Map<String, Object> run = (Map<String, Object>) view.get("run");
        assertEquals(Boolean.TRUE, run.get("boundMissing"));
        assertNull(run.get("bound"));
    }

    @Test
    void batchScopeMapsAndKeepsBatchOnlyReasons() {
        Map<String, Object> skipReasons = new LinkedHashMap<String, Object>();
        skipReasons.put("BUDGET_SAMPLE_UNSELECTED", 3);
        skipReasons.put("CONTEXT_OVERFLOW", 2);
        skipReasons.put("BUDGET_DIFF_ONLY", 5);
        skipReasons.put("ENGINE_ERROR", 1);
        Map<String, Object> view = CoverageScopeAligner.buildScopeView(runSummary("COMPLETE", false), skipReasons);
        assertEquals("COMPLETE", view.get("displayStatus"));
        @SuppressWarnings("unchecked")
        Map<String, Object> batch = (Map<String, Object>) view.get("batch");
        // 跳过计数原样保留（不吞不改）
        @SuppressWarnings("unchecked")
        Map<String, Object> byReason = (Map<String, Object>) batch.get("skippedByReason");
        assertEquals(3, byReason.get("BUDGET_SAMPLE_UNSELECTED"));
        assertEquals(1, byReason.get("ENGINE_ERROR"));
        // 映射：BUDGET_FILES ← 采样未选；BUDGET_TOKENS ← 上下文溢出
        @SuppressWarnings("unchecked")
        Map<String, Object> mapped = (Map<String, Object>) batch.get("mappedBoundReasons");
        assertTrue(((java.util.List<?>) mapped.get("BUDGET_FILES")).contains("BUDGET_SAMPLE_UNSELECTED"));
        assertTrue(((java.util.List<?>) mapped.get("BUDGET_TOKENS")).contains("CONTEXT_OVERFLOW"));
        // batch-only 清单诚实保留
        java.util.List<?> batchOnly = (java.util.List<?>) batch.get("batchOnlyReasons");
        assertTrue(batchOnly.contains("BUDGET_DIFF_ONLY"));
        assertTrue(batchOnly.contains("ENGINE_ERROR"));
    }

    @Test
    void emptyBatchScopeIsOmitted() {
        Map<String, Object> view = CoverageScopeAligner.buildScopeView(runSummary("COMPLETE", false), null);
        assertFalse(view.containsKey("batch"));
        Map<String, Object> empty = new LinkedHashMap<String, Object>();
        assertFalse(CoverageScopeAligner.buildScopeView(null, empty).containsKey("batch"));
    }
}
