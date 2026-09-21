package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.AuditTaskStageEventRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.impl.AuditTaskServiceImpl;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AuditTaskSystemMetricsTest {

    @Test
    void getTaskSystemMetricsExposesHeapAndSummarySizeWithoutFindAll() {
        AuditTaskRepository taskRepository = mock(AuditTaskRepository.class);
        when(taskRepository.countByStatus(AuditTask.TaskStatus.pending)).thenReturn(1L);
        when(taskRepository.countByStatus(AuditTask.TaskStatus.running)).thenReturn(2L);
        when(taskRepository.countByStatus(AuditTask.TaskStatus.success)).thenReturn(3L);
        when(taskRepository.countByStatus(AuditTask.TaskStatus.failed)).thenReturn(0L);
        when(taskRepository.countByStatus(AuditTask.TaskStatus.cancelled)).thenReturn(0L);
        when(taskRepository.countByStatus(AuditTask.TaskStatus.timeout)).thenReturn(0L);
        when(taskRepository.count()).thenReturn(6L);
        when(taskRepository.fetchResultSummarySizeStats())
                .thenReturn(Collections.<Object[]>singletonList(new Object[] {6L, 1200L, 400L}));

        AuditTaskServiceImpl service = new AuditTaskServiceImpl(
                taskRepository,
                mock(AuditTaskStageEventRepository.class),
                mock(VulnerabilityRepository.class),
                null, null, null, null, null);

        Map<String, Object> metrics = service.getTaskSystemMetrics();

        assertEquals(2L, metrics.get("runningCount"));
        assertEquals(1200L, metrics.get("resultSummaryChars"));
        assertEquals(400L, metrics.get("resultSummaryMaxChars"));
        assertTrue(((Number) metrics.get("heapUsedBytes")).longValue() > 0L);
        assertTrue(metrics.containsKey("heapMaxBytes"));
        verify(taskRepository, never()).findAll();
    }
}
