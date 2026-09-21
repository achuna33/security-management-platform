package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskListProjection;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.AuditTaskStageEventRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.impl.AuditTaskServiceImpl;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 列表接口不得 {@code findAll()} 全列（含十余 MB 的 result_summary），否则会打爆堆。
 */
class AuditTaskListQueryTest {

    @Test
    void getAllAuditTasksUsesProjectionAndOmitsResultSummary() {
        AuditTaskRepository taskRepository = mock(AuditTaskRepository.class);
        AuditTaskListProjection row = mock(AuditTaskListProjection.class);
        when(row.getId()).thenReturn(87L);
        when(row.getProjectId()).thenReturn(3L);
        when(row.getProjectName()).thenReturn("demo");
        when(row.getName()).thenReturn("scan");
        when(row.getStatus()).thenReturn(AuditTask.TaskStatus.success);
        when(row.getScanType()).thenReturn(AuditTask.ScanType.STATIC);
        when(row.getResultSummaryCard()).thenReturn(
                "{\"ruleGroupCount\":2,\"totalVulnerabilities\":5,\"componentScan\":{\"totalComponents\":3}}");
        when(taskRepository.findAllListRows()).thenReturn(Collections.singletonList(row));

        AuditTaskServiceImpl service = new AuditTaskServiceImpl(
                taskRepository,
                mock(AuditTaskStageEventRepository.class),
                mock(VulnerabilityRepository.class),
                null, null, null, null, null);

        List<AuditTaskDTO> dtos = service.getAllAuditTasks();

        verify(taskRepository, never()).findAll();
        assertEquals(1, dtos.size());
        assertEquals(87L, dtos.get(0).getId());
        assertEquals(3L, dtos.get(0).getProjectId());
        assertEquals("demo", dtos.get(0).getProjectName());
        assertEquals("success", dtos.get(0).getStatus());
        assertEquals(2, ((Number) dtos.get(0).getResultSummary().get("ruleGroupCount")).intValue());
        assertEquals(5, ((Number) dtos.get(0).getResultSummary().get("totalVulnerabilities")).intValue());
        assertNull(dtos.get(0).getScanOptionsJson());
    }

    @Test
    void getAllAuditTasksLeavesResultSummaryNullWhenCardMissing() {
        AuditTaskRepository taskRepository = mock(AuditTaskRepository.class);
        AuditTaskListProjection row = mock(AuditTaskListProjection.class);
        when(row.getId()).thenReturn(1L);
        when(row.getStatus()).thenReturn(AuditTask.TaskStatus.success);
        when(taskRepository.findAllListRows()).thenReturn(Collections.singletonList(row));

        AuditTaskServiceImpl service = new AuditTaskServiceImpl(
                taskRepository,
                mock(AuditTaskStageEventRepository.class),
                mock(VulnerabilityRepository.class),
                null, null, null, null, null);

        assertNull(service.getAllAuditTasks().get(0).getResultSummary());
        verify(taskRepository, never()).findAll();
    }
}
