package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.webhook.ScanTaskWebhookNotifier;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 终态守卫（先到先得）：任务已 cancelled/timeout 等终态后，
 * 迟到的 complete/fail/timeout 写不得覆写；running 状态正常写入。
 */
class AuditTaskTerminalGuardTest {

    private AuditTaskRepository repository;
    private AuditTaskServiceImpl service;
    private AuditTask task;

    @BeforeEach
    void setUp() {
        repository = mock(AuditTaskRepository.class);
        service = new AuditTaskServiceImpl(
                repository,
                mock(com.codeaudit.code_audit_backend.repository.AuditTaskStageEventRepository.class),
                mock(com.codeaudit.code_audit_backend.repository.VulnerabilityRepository.class),
                mock(ProjectService.class),
                new ObjectMapper(),
                mock(com.codeaudit.code_audit_backend.audit.AuditTaskProcessor.class),
                mock(com.codeaudit.code_audit_backend.scan.ScanPipelineService.class),
                mock(ScanTaskWebhookNotifier.class));

        Project project = mock(Project.class);
        when(project.getId()).thenReturn(7L);
        when(project.getName()).thenReturn("proj-7");

        task = new AuditTask();
        task.setId(11L);
        task.setProject(project);
        task.setScanType(AuditTask.ScanType.STATIC);
        task.setName("t-11");
        when(repository.findById(11L)).thenReturn(Optional.of(task));
    }

    private void assertCancelledNotOverwritten() {
        assertEquals("cancelled", service.completeAuditTask(11L, "{\"ok\":true}").getStatus());
        assertEquals("cancelled", service.failAuditTask(11L, "boom").getStatus());
        service.markTaskTimeout(11L, "timeout");
        assertEquals(AuditTask.TaskStatus.cancelled, task.getStatus());
        verify(repository, never()).save(any(AuditTask.class));
    }

    @Test
    void lateCompleteFailTimeoutDoNotOverwriteCancelled() {
        task.setStatus(AuditTask.TaskStatus.cancelled);
        assertCancelledNotOverwritten();
    }

    @Test
    void lateCompleteFailDoNotOverwriteTimeout() {
        task.setStatus(AuditTask.TaskStatus.timeout);
        assertEquals("timeout", service.completeAuditTask(11L, "{}").getStatus());
        assertEquals("timeout", service.failAuditTask(11L, "late").getStatus());
        verify(repository, never()).save(any(AuditTask.class));
    }

    @Test
    void runningTaskCompletesNormally() {
        task.setStatus(AuditTask.TaskStatus.running);
        when(repository.save(any(AuditTask.class))).thenReturn(task);
        assertEquals("success", service.completeAuditTask(11L, "{}").getStatus());
        verify(repository).save(any(AuditTask.class));
    }
}
