package com.codeaudit.code_audit_backend.audit.cpg.taint;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

class ConfidenceDistributionMonitorEngineTest {

    @Test
    void nonJavaEngineDoesNotAlertOnSmallFullScoreSamples() {
        ConfidenceDistributionMonitor monitor = new ConfidenceDistributionMonitor(3, 0.9d);
        for (int i = 0; i < 4; i++) {
            monitor.record("rule-go", 1.0d);
        }
        assertTrue(monitor.buildReportLines().stream().anyMatch(line -> line.contains("[ALERT]")));
        assertTrue(monitor.buildReportLines("GO_DEEP").stream()
                .noneMatch(line -> line.contains("[ALERT]")));
    }
}
