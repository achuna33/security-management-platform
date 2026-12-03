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
        AuditTask internal = new AuditTask();
        internal.setEngine("INTERNAL");
        when(auditTaskService.getAuditTaskEntityById(8L)).thenReturn(internal);
        when(workerLogStore.read(WorkerLogStore.OWNER_TASK, "8", 500)).thenReturn(Optional.empty());

        ResponseEntity<WorkerLogViewDTO> response = newController().getWorkerLogs(8L, 500);

        assertFalse(response.getBody().isAvailable());
        // 任务还在保留期内：说明是哪类引擎不产生日志，而不是被清理
        String reason = response.getBody().getMissingReason();
        assertTrue(reason.contains("没有留下 worker 日志"));
        assertTrue(reason.contains("引擎：INTERNAL"), "应点名该任务的引擎");
        assertTrue(reason.contains("内置引擎"), "应说明内置引擎不产生 worker 日志");
    }

    @Test
    void explainsRetentionCleanupWhenTheTaskIsOlderThanTheRetentionWindow() {
        AuditTask old = new AuditTask();
        old.setEngine("NODE_SAST");
        old.setEndTime(java.time.LocalDateTime.now().minusDays(30));
        when(auditTaskService.getAuditTaskEntityById(9L)).thenReturn(old);
        when(workerLogStore.read(WorkerLogStore.OWNER_TASK, "9", 500)).thenReturn(Optional.empty());
        when(workerLogStore.isBeyondRetention(old.getEndTime())).thenReturn(true);
        when(workerLogStore.getRetentionDays()).thenReturn(7);

        ResponseEntity<WorkerLogViewDTO> response = newController().getWorkerLogs(9L, 500);

        String reason = response.getBody().getMissingReason();
        assertTrue(reason.contains("超过保留期"));
        assertTrue(reason.contains("7"));
        assertTrue(reason.contains("app.worker-log.retention-days"), "应告诉人保留期在哪调");
    }
}
