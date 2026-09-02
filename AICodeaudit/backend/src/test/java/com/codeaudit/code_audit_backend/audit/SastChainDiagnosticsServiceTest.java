package com.codeaudit.code_audit_backend.audit;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class SastChainDiagnosticsServiceTest {

    @Test
    void normalizeDiagnosticSinkPatternKeepsRegexAndNormalizesMethodPattern() {
        assertEquals("java.lang.Runtime.exec.*",
                SastChainDiagnosticsService.normalizeDiagnosticSinkPattern("java.lang.Runtime.exec(java.lang.String)"));
        assertEquals(".*exec.*",
                SastChainDiagnosticsService.normalizeDiagnosticSinkPattern(".*exec.*"));
        assertEquals(".*",
                SastChainDiagnosticsService.normalizeDiagnosticSinkPattern("  "));
    }
}
