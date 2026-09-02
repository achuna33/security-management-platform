package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ComponentScanQueryServiceTest {

    @Mock
    private ProjectComponentRepository projectComponentRepository;

    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;

    @Mock
    private AuditTaskRepository auditTaskRepository;

    @Mock
    private ComponentScanIntelHelper componentScanIntelHelper;

    @Mock
    private FindingTriageService findingTriageService;

    private ComponentScanQueryService service;

    @BeforeEach
    void setUp() {
        service = new ComponentScanQueryService(
                projectComponentRepository,
                componentVulnerabilityRepository,
                auditTaskRepository,
                componentScanIntelHelper,
                findingTriageService);
    }

    @Test
    void getComponentSummaryUsesCountQueriesWithoutIntelStatusProbe() {
        AuditTask task = new AuditTask();
        task.setId(11L);
        when(auditTaskRepository.findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(
                1L, AuditTask.TaskStatus.success)).thenReturn(Optional.of(task));
        when(projectComponentRepository.countByAuditTaskId(11L)).thenReturn(120L);
        when(componentVulnerabilityRepository.countByAuditTaskId(11L)).thenReturn(18L);
        when(componentVulnerabilityRepository.countDistinctComponentsByAuditTaskId(11L)).thenReturn(7L);

        Map<String, Object> summary = service.getComponentSummary(1L);

        assertEquals(120L, summary.get("totalComponents"));
        assertEquals(18L, summary.get("totalComponentVulns"));
        assertEquals(7L, summary.get("vulnerableComponents"));
        assertEquals(11L, summary.get("taskId"));
        verify(componentScanIntelHelper, never()).probe();
        verify(componentScanIntelHelper, never()).snapshotOnly();
    }

    @Test
    void getComponentSummaryDoesNotFallbackToAnotherEngine() {
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusOrderByEndTimeDescIdDesc(
                1L, "JAVA_DEEP", AuditTask.TaskStatus.success)).thenReturn(Optional.empty());

        Map<String, Object> summary = service.getComponentSummary(1L, null, "JAVA_DEEP");

        assertEquals(0L, summary.get("totalComponents"));
        assertEquals(0L, summary.get("totalComponentVulns"));
        assertEquals(0L, summary.get("vulnerableComponents"));
        assertEquals(null, summary.get("taskId"));
        verify(projectComponentRepository, never()).countByProject_Id(1L);
        verify(componentVulnerabilityRepository, never()).countByProject_Id(1L);
    }
}
