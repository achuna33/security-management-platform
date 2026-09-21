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
