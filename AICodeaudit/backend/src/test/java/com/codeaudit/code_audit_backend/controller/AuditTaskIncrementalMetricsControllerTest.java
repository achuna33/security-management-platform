package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.worker.WorkerLogStore;
import com.codeaudit.code_audit_backend.audit.AuditTaskProcessor;
import com.codeaudit.code_audit_backend.scan.ScanArtifactIngestService;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanRuntimeMetrics;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;

import java.util.Collections;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuditTaskIncrementalMetricsControllerTest {

    @Mock
    private AuditTaskService auditTaskService;
    @Mock
    private AuditTaskProcessor auditTaskProcessor;
    @Mock
    private ScanArtifactIngestService scanArtifactIngestService;
    @Mock
    private IncrementalScanRuntimeMetrics incrementalScanRuntimeMetrics;
    @Mock
    private WorkerLogStore workerLogStore;

    @Test
    void getTaskMetricsIncludesIncrementalRuntimeSnapshot() {
        Map<String, Object> incremental = Collections.<String, Object>singletonMap("plans", "snapshot");
        when(auditTaskService.getTaskSystemMetrics()).thenReturn(Collections.<String, Object>emptyMap());
        when(auditTaskProcessor.getRuntimeMetrics()).thenReturn(Collections.<String, Object>emptyMap());
        when(incrementalScanRuntimeMetrics.snapshot()).thenReturn(incremental);
        AuditTaskController controller = new AuditTaskController(
                auditTaskService,
                auditTaskProcessor,
                scanArtifactIngestService,
                incrementalScanRuntimeMetrics,
                workerLogStore,
                null,
                null);

        ResponseEntity<Map<String, Object>> response = controller.getTaskMetrics();

        assertEquals(200, response.getStatusCodeValue());
        assertEquals(incremental, response.getBody().get("incremental"));
    }
}
