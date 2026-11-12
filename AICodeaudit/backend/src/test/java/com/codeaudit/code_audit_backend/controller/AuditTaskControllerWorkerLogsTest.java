package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.worker.WorkerLogStore;
import com.codeaudit.code_audit_backend.audit.AuditTaskProcessor;
import com.codeaudit.code_audit_backend.dto.WorkerLogViewDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.scan.ScanArtifactIngestService;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanRuntimeMetrics;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AuditTaskControllerWorkerLogsTest {

    private final AuditTaskService auditTaskService = mock(AuditTaskService.class);
    private final WorkerLogStore workerLogStore = mock(WorkerLogStore.class);

    private AuditTaskController newController() {
        return new AuditTaskController(
                auditTaskService,
                mock(AuditTaskProcessor.class),
                mock(ScanArtifactIngestService.class),
                mock(IncrementalScanRuntimeMetrics.class),
                workerLogStore,
                null,
                null);
    }

    @Test
    void returnsLogViewKeyedByTaskId() {
        when(auditTaskService.getAuditTaskEntityById(7L)).thenReturn(new AuditTask());
        when(workerLogStore.read(WorkerLogStore.OWNER_TASK, "7", 500))
                .thenReturn(Optional.of(new WorkerLogStore.WorkerLogView("line1\n", true, 1)));

        ResponseEntity<WorkerLogViewDTO> response = newController().getWorkerLogs(7L, 500);

        assertTrue(response.getBody().isAvailable());
        assertTrue(response.getBody().isTruncated());
        assertEquals("line1\n", response.getBody().getContent());
        verify(workerLogStore).read(eq(WorkerLogStore.OWNER_TASK), eq("7"), eq(500));
    }

    @Test
    void returnsExplicitMissingReasonWhenNoLog() {
        when(auditTaskService.getAuditTaskEntityById(8L)).thenReturn(new AuditTask());
        when(workerLogStore.read(WorkerLogStore.OWNER_TASK, "8", 500)).thenReturn(Optional.empty());

        ResponseEntity<WorkerLogViewDTO> response = newController().getWorkerLogs(8L, 500);

        assertFalse(response.getBody().isAvailable());
        assertTrue(response.getBody().getMissingReason().contains("未接入"));
    }
}
