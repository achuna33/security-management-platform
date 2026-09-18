package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class SastRuleExecutionResultCoverageTest {

    @Test
    void truncatedRunIsPartialAndExposesCoverageMetrics() {
        Map<String, Object> coverage = new LinkedHashMap<String, Object>();
        coverage.put("analyzedSinkCount", 50);
        coverage.put("unanalyzedSinkCount", 30);
        coverage.put("analyzedPathCount", 100);
        coverage.put("unanalyzedPathCount", 20);
        AnalysisWarning warning = AnalysisWarning.builder()
                .code("TAINT_QUERY_TRUNCATED")
                .message("仍有 50 项 Sink/路径未分析")
                .count(50)
                .build();
        SastRuleExecutionResult result = SastRuleExecutionResult.detailed(
                "java",
                Collections.<com.codeaudit.code_audit_backend.entity.SastRule>emptyList(),
                1,
                Collections.<Long, java.util.List<java.util.Map<String, Object>>>emptyMap(),
                0, 0, 0, 0, 0, 1,
                Collections.singletonList(warning),
                coverage);

        assertEquals(AnalysisCompleteness.PARTIAL, result.getCompleteness());
        assertEquals(50, result.getStageMetrics().get("analyzedSinkCount"));
        assertEquals(30, result.getStageMetrics().get("unanalyzedSinkCount"));
        assertEquals(100, result.getStageMetrics().get("analyzedPathCount"));
        assertEquals(20, result.getStageMetrics().get("unanalyzedPathCount"));
        assertEquals("TAINT_QUERY_TRUNCATED", result.getWarnings().get(0).getCode());
    }
}
