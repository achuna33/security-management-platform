package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TaintQueryResumeCursorTest {

    @Test
    void truncatedPageYieldsResumeCursorNotCompleteEmptySuccess() {
        TaintQueryResumeCursor start = TaintQueryResumeCursor.start();
        TaintQueryResumeCursor next = start.afterScanning(50, true);
        assertNotNull(next);
        assertEquals(50, next.getSinkSkip());

        SastCallChainQueryResult truncated = new SastCallChainQueryResult(
                Collections.<java.util.Map<String, Object>>emptyList(),
                true, 80L, 120, 100, 100, 12, 50, 50);
        assertTrue(truncated.isTruncated());
        assertEquals(30, truncated.getUnanalyzedSinkCount());
        assertNotNull(truncated.getResumeCursor());
        assertEquals(50, truncated.getResumeCursor().getSinkSkip());

        SastRuleExecutionResult execution = SastRuleExecutionResult.detailed(
                "java",
                Collections.<com.codeaudit.code_audit_backend.entity.SastRule>emptyList(),
                1,
                Collections.<Long, java.util.List<java.util.Map<String, Object>>>emptyMap(),
                0, 0, 0, 0, 0, 1,
                Collections.singletonList(com.codeaudit.code_audit_backend.analysis.AnalysisWarning.builder()
                        .code("TAINT_QUERY_TRUNCATED")
                        .message("仍有 30 项 Sink/路径未分析")
                        .count(30)
                        .build()),
                new java.util.LinkedHashMap<String, Object>());
        assertEquals(AnalysisCompleteness.PARTIAL, execution.getCompleteness());
        assertEquals(0, execution.getPersistedFindingCount());
    }

    @Test
    void completePageClearsResumeCursor() {
        assertNull(new TaintQueryResumeCursor(50).afterScanning(30, false));
        SastCallChainQueryResult complete = new SastCallChainQueryResult(
                Collections.<java.util.Map<String, Object>>emptyList(),
                false, 10L, 10, 10, 100, 12, 50, 10);
        assertNull(complete.getResumeCursor());
        assertEquals(0, complete.getUnanalyzedSinkCount());
    }

    @Test
    void resumeSkipAccumulatesAcrossPages() {
        TaintQueryResumeCursor page2 = new TaintQueryResumeCursor(50).afterScanning(50, true);
        assertEquals(100, page2.getSinkSkip());
        SastCallChainQueryResult resumed = new SastCallChainQueryResult(
                Collections.<java.util.Map<String, Object>>emptyList(),
                true, 120L, 40, 40, 100, 12, 50, 50)
                .withResumeCursor(page2);
        assertEquals(100, resumed.getResumeCursor().getSinkSkip());
        assertTrue(resumed.isTruncated());
    }
}
