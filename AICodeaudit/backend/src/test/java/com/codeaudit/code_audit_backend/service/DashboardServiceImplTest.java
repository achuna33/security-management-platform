package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.DashboardStatsDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.impl.DashboardServiceImpl;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class DashboardServiceImplTest {

    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;

    @InjectMocks
    private DashboardServiceImpl service;

    @Test
    void getDashboardStatsUsesCountsNotFullTaskEntities() {
        when(projectRepository.count()).thenReturn(4L);
        when(projectRepository.countByStatus(Project.ProjectStatus.active)).thenReturn(3L);
        when(auditTaskRepository.count()).thenReturn(10L);
        when(auditTaskRepository.countByStatus(AuditTask.TaskStatus.success)).thenReturn(7L);
        when(vulnerabilityRepository.count()).thenReturn(20L);
        // TODO-174 严重度计数走 countBySeverityIgnoreCase（权威大写），不再全量加载实体
        when(vulnerabilityRepository.countBySeverityIgnoreCase("CRITICAL")).thenReturn(2L);
        when(vulnerabilityRepository.countBySeverityIgnoreCase("HIGH")).thenReturn(9L);
        when(vulnerabilityRepository.countBySeverityIgnoreCase("MEDIUM")).thenReturn(4L);
        when(vulnerabilityRepository.countBySeverityIgnoreCase("LOW")).thenReturn(5L);

        DashboardStatsDTO stats = service.getDashboardStats();

        assertEquals(4L, stats.getTotalProjects());
        assertEquals(3L, stats.getActiveProjects());
        assertEquals(10L, stats.getTotalAuditTasks());
        assertEquals(7L, stats.getCompletedTasks());
        assertEquals(20L, stats.getTotalVulnerabilities());
        assertEquals(2L, stats.getCriticalSeverityVulnerabilities());
        assertEquals(9L, stats.getHighSeverityVulnerabilities());
        assertEquals(4L, stats.getMediumSeverityVulnerabilities());
        assertEquals(5L, stats.getLowSeverityVulnerabilities());
        verify(auditTaskRepository, never()).findAll();
        verify(projectRepository, never()).findAll();
        verify(vulnerabilityRepository, never()).findBySeverity(anyString());
    }
}
