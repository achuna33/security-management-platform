package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TaintResumeStoreTest {

    @Test
    void truncatedResultPersistsCursorForNextScan() {
        TaintResumeStore store = new TaintResumeStore();
        SastCallChainQueryResult truncated = new SastCallChainQueryResult(
                Collections.<java.util.Map<String, Object>>emptyList(),
                true, 80L, 120, 50, 50, 12, 50, 50);
        assertEquals(30, truncated.getUnanalyzedSinkCount());
        store.save(7, "exec\\(", truncated.getResumeCursor());
        assertEquals(50, store.load(7, "exec\\(").getSinkSkip());
        assertEquals(50, store.peekSkip(7, "exec\\("));
    }

    @Test
    void completeResultClearsCursor() {
        TaintResumeStore store = new TaintResumeStore();
        store.save(7, "exec\\(", new TaintQueryResumeCursor(50));
        store.save(7, "exec\\(", null);
        assertEquals(0, store.load(7, "exec\\(").getSinkSkip());
    }

    @Test
    void rescanClearsProjectCursorsSoFirstNSinksAreReanalyzed() {
        // 回归：截断留下 skip=N 游标后触发全量/覆盖重扫——游标必须清零，
        // 否则前 N 个 Sink 永不再分析（跨扫描漏检）
        TaintResumeStore store = new TaintResumeStore();
        store.save(7, "exec\\(", new TaintQueryResumeCursor(50));
        store.save(7, "query\\(", new TaintQueryResumeCursor(12));
        store.save(8, "exec\\(", new TaintQueryResumeCursor(30));

        int removed = store.clearForProject(7);

        assertEquals(2, removed);
        assertEquals(0, store.load(7, "exec\\(").getSinkSkip(), "重扫后必须从第 0 个 Sink 开始");
        assertEquals(0, store.load(7, "query\\(").getSinkSkip());
        assertEquals(0, store.peekSkip(7, "exec\\("));
        assertEquals(30, store.load(8, "exec\\(").getSinkSkip(), "其他项目的游标不受影响");
    }

    @Test
    void clearForProjectDoesNotCrossMatchProjectIds() {
        // 项目 1 与 12 的键前缀不可互相误伤（"1:" 不是 "12:" 的前缀）
        TaintResumeStore store = new TaintResumeStore();
        store.save(1, "exec\\(", new TaintQueryResumeCursor(5));
        store.save(12, "exec\\(", new TaintQueryResumeCursor(9));

        assertEquals(1, store.clearForProject(1));
        assertEquals(9, store.load(12, "exec\\(").getSinkSkip());
    }

    @Test
    void resumeDoesNotMarkPartialAsCompleteZeroRisk() {
        SastCallChainQueryResult truncated = new SastCallChainQueryResult(
                Collections.<java.util.Map<String, Object>>emptyList(),
                true, 80L, 10, 0, 50, 12, 50, 50);
        assertTrue(truncated.isTruncated());
        assertTrue(truncated.getUnanalyzedSinkCount() > 0);
        SastRuleExecutionResult execution = SastRuleExecutionResult.detailed(
                "java",
                Collections.<com.codeaudit.code_audit_backend.entity.SastRule>emptyList(),
                1,
                Collections.<Long, java.util.List<java.util.Map<String, Object>>>emptyMap(),
                0, 0, 0, 0, 0, 1,
                Collections.singletonList(com.codeaudit.code_audit_backend.analysis.AnalysisWarning.builder()
                        .code("TAINT_QUERY_TRUNCATED")
                        .message("仍有 " + truncated.getUnanalyzedSinkCount() + " 项 Sink/路径未分析")
                        .count(truncated.getUnanalyzedSinkCount())
                        .build()),
                new java.util.LinkedHashMap<String, Object>());
        assertEquals(AnalysisCompleteness.PARTIAL, execution.getCompleteness());
        assertNotEquals(AnalysisCompleteness.COMPLETE, execution.getCompleteness());
        assertEquals(0, execution.getPersistedFindingCount());
    }
}
