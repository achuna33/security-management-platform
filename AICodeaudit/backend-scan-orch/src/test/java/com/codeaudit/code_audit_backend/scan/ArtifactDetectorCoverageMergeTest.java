package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ArtifactDetectorCoverageMergeTest {

    @Test
    void pythonZeroDetectorHitsDoNotClaimMainEngineSastComplete() {
        ArtifactDetectorCoverageMerge.Decision decision = ArtifactDetectorCoverageMerge.merge(
                AnalysisCompleteness.COMPLETE,
                AnalysisEngineCodes.INTERNAL,
                "python",
                0,
                false);
        assertEquals(AnalysisCompleteness.PARTIAL, decision.getCompleteness());
        assertFalse(decision.isSastCompleteForMerge());
        assertTrue(hasCode(decision, ArtifactDetectorCoverageMerge.NOT_MAIN_ENGINE_TAINT));
        assertTrue(hasCode(decision, ArtifactDetectorCoverageMerge.LIGHTWEIGHT));
        assertFalse(decision.getMessage().contains("SAST 已完成"));
    }

    @Test
    void javascriptOnInternalZeroHitsIsLightweightNotTaintComplete() {
        ArtifactDetectorCoverageMerge.Decision decision = ArtifactDetectorCoverageMerge.merge(
                AnalysisCompleteness.COMPLETE,
                AnalysisEngineCodes.INTERNAL_FAST,
                "typescript",
                0,
                false);
        assertEquals(AnalysisCompleteness.PARTIAL, decision.getCompleteness());
        assertFalse(decision.isSastCompleteForMerge());
        assertTrue(hasCode(decision, ArtifactDetectorCoverageMerge.NOT_MAIN_ENGINE_TAINT));
    }

    @Test
    void javaMainEngineCompletenessIsNotUpgradedOrClearedByZeroDetectorHits() {
        ArtifactDetectorCoverageMerge.Decision complete = ArtifactDetectorCoverageMerge.merge(
                AnalysisCompleteness.COMPLETE,
                AnalysisEngineCodes.INTERNAL,
                "java",
                0,
                false);
        assertEquals(AnalysisCompleteness.COMPLETE, complete.getCompleteness());
        assertTrue(complete.isSastCompleteForMerge());
        assertFalse(hasCode(complete, ArtifactDetectorCoverageMerge.NOT_MAIN_ENGINE_TAINT));
        assertTrue(hasCode(complete, ArtifactDetectorCoverageMerge.LIGHTWEIGHT));

        ArtifactDetectorCoverageMerge.Decision partial = ArtifactDetectorCoverageMerge.merge(
                AnalysisCompleteness.PARTIAL,
                AnalysisEngineCodes.INTERNAL,
                "java",
                0,
                false);
        assertEquals(AnalysisCompleteness.PARTIAL, partial.getCompleteness());
        assertFalse(partial.isSastCompleteForMerge());
    }

    @Test
    void applyToMarksPythonResultPartialWithoutCallingItSastComplete() {
        AnalysisResult result = AnalysisResult.builder()
                .completeness(AnalysisCompleteness.COMPLETE)
                .build();
        ArtifactDetectorCoverageMerge.merge(
                AnalysisCompleteness.COMPLETE,
                AnalysisEngineCodes.INTERNAL,
                "python",
                0,
                false).applyTo(result);
        assertEquals(AnalysisCompleteness.PARTIAL, result.getCompleteness());
        assertTrue(result.getDegradedReason() != null
                && result.getDegradedReason().contains("不能当作该语言 SAST/污点分析已完成"));
        assertFalse(result.getDegradedReason().contains("SAST 已完成"));
    }

    @Test
    void nodeSastJavascriptKeepsMainEngineCompleteness() {
        ArtifactDetectorCoverageMerge.Decision decision = ArtifactDetectorCoverageMerge.merge(
                AnalysisCompleteness.COMPLETE,
                AnalysisEngineCodes.NODE_SAST,
                "javascript",
                0,
                false);
        assertEquals(AnalysisCompleteness.COMPLETE, decision.getCompleteness());
        assertTrue(decision.isSastCompleteForMerge());
        assertFalse(hasCode(decision, ArtifactDetectorCoverageMerge.NOT_MAIN_ENGINE_TAINT));
    }

    @Test
    void pythonSastKeepsMainEngineCompleteness() {
        // PYTHON_SAST 落地后 python 与 javascript 同口径：主引擎执行时不再按 detector-only 降级
        ArtifactDetectorCoverageMerge.Decision decision = ArtifactDetectorCoverageMerge.merge(
                AnalysisCompleteness.COMPLETE,
                AnalysisEngineCodes.PYTHON_SAST,
                "python",
                0,
                false);
        assertEquals(AnalysisCompleteness.COMPLETE, decision.getCompleteness());
        assertTrue(decision.isSastCompleteForMerge());
        assertFalse(hasCode(decision, ArtifactDetectorCoverageMerge.NOT_MAIN_ENGINE_TAINT));
    }

    private static boolean hasCode(ArtifactDetectorCoverageMerge.Decision decision, String code) {
        for (AnalysisWarning warning : decision.getWarnings()) {
            if (code.equals(warning.getCode())) {
                return true;
            }
        }
        return false;
    }
}
