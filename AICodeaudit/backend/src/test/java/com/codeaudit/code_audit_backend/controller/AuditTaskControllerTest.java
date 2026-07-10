package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.AuditTaskProcessor;
import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuditTaskControllerTest {

    @Mock
    private AuditTaskService auditTaskService;

    @Mock
    private AuditTaskProcessor auditTaskProcessor;

    @InjectMocks
    private AuditTaskController auditTaskController;

    @Test
    void getTaskProgress_shouldReturnProgressPayload() {
        Map<String, Object> progress = new HashMap<>();
        progress.put("taskId", 12L);
        progress.put("status", "running");
        progress.put("progressPercent", 35);

        when(auditTaskService.getTaskProgress(12L)).thenReturn(progress);

        ResponseEntity<Map<String, Object>> response = auditTaskController.getTaskProgress(12L);

        assertEquals(200, response.getStatusCodeValue());
        assertNotNull(response.getBody());
        assertEquals("running", response.getBody().get("status"));
    }

    @Test
    void cancelAndRetry_shouldDelegateToService() {
        AuditTaskDTO cancelled = new AuditTaskDTO();
        cancelled.setId(3L);
        cancelled.setStatus("cancelled");

        AuditTaskDTO retried = new AuditTaskDTO();
        retried.setId(3L);
        retried.setStatus("pending");

        when(auditTaskService.cancelAuditTask(3L)).thenReturn(cancelled);
        when(auditTaskService.retryAuditTask(3L)).thenReturn(retried);

        ResponseEntity<AuditTaskDTO> cancelResponse = auditTaskController.cancelAuditTask(3L);
        ResponseEntity<AuditTaskDTO> retryResponse = auditTaskController.retryAuditTask(3L);

        assertEquals("cancelled", cancelResponse.getBody().getStatus());
        assertEquals("pending", retryResponse.getBody().getStatus());
        verify(auditTaskService).cancelAuditTask(3L);
        verify(auditTaskService).retryAuditTask(3L);
    }
}
