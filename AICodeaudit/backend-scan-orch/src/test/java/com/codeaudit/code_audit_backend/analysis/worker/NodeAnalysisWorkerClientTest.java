package com.codeaudit.code_audit_backend.analysis.worker;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class NodeAnalysisWorkerClientTest {

    @Test
    void sanitizeRunIdStripsColonFromPlatformIds() {
        assertEquals("183_NODE_SAST_latest",
                NodeAnalysisWorkerClient.sanitizeRunId("183:NODE_SAST:latest"));
    }
}
