package com.codeaudit.code_audit_backend.analysis;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * M-R3 候选规模启发式：候选越少可略加深（≤10 → 14，其余 → 12），无候选不设置（0）。
 * 与 Worker 侧 ABSOLUTE_MAX_CALL_DEPTH=14 对齐（php MaxCallDepthAndDynamicFnTest 同步覆盖）。
 */
class PhpCandidateDepthHeuristicTest {

    @Test
    void noCandidatesKeepsDefaultDepth() {
        assertEquals(0, PhpStaticAnalysisEngine.resolveRequestedMaxCallDepth(0));
    }

    @Test
    void fewCandidatesDeepenToFourteen() {
        assertEquals(14, PhpStaticAnalysisEngine.resolveRequestedMaxCallDepth(1));
        assertEquals(14, PhpStaticAnalysisEngine.resolveRequestedMaxCallDepth(10));
    }

    @Test
    void manyCandidatesStayAtTwelve() {
        assertEquals(12, PhpStaticAnalysisEngine.resolveRequestedMaxCallDepth(11));
        assertEquals(12, PhpStaticAnalysisEngine.resolveRequestedMaxCallDepth(500));
    }
}
