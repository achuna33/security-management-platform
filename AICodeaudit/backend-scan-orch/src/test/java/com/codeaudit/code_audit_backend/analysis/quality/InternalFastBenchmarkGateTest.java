package com.codeaudit.code_audit_backend.analysis.quality;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InternalFastBenchmarkGateTest {

    @Test
    void scoresOnlyInternalFastAndDoesNotMixJavaDeep() {
        InternalFastBenchmarkGate.Report report = InternalFastBenchmarkGate.run();
        assertEquals(AnalysisEngineCodes.INTERNAL_FAST, report.engine);
        assertFalse(AnalysisEngineCodes.JAVA_DEEP.equals(report.engine));
        assertFalse(AnalysisEngineCodes.AI_MEM.equals(report.engine));
        assertTrue(report.passed,
                "P=" + report.precision + " R=" + report.recall + " cases=" + describe(report));
        assertTrue(report.precision + 1e-9 >= report.snapshotPrecision - InternalFastBenchmarkGate.MAX_DROP);
        assertTrue(report.recall + 1e-9 >= report.snapshotRecall - InternalFastBenchmarkGate.MAX_DROP);
    }

    private static String describe(InternalFastBenchmarkGate.Report report) {
        StringBuilder text = new StringBuilder();
        for (InternalFastBenchmarkGate.CaseResult item : report.cases) {
            text.append(item.id).append('=').append(item.verdict).append(';');
        }
        return text.toString();
    }
}
