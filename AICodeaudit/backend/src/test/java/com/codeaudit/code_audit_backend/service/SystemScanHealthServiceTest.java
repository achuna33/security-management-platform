package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.SystemScanHealthDto;
import com.codeaudit.code_audit_backend.entity.BusinessLine;
import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.AuditTaskMetaProjection;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SystemScanHealthServiceTest {

    @Mock
    private SystemRepository systemRepository;
    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private ProjectFindingRepository projectFindingRepository;

    @InjectMocks
    private SystemScanHealthService service;

    @Test
    void queryBuildsSystemHealthFromScansAndOpenFindings() {
        System overdueSystem = system(1L, "订单系统", "alice");
        System neverScannedSystem = system(2L, "支付系统", "bob");
        Project overdueProject = project(11L, overdueSystem.getId(), "v1");
        Project neverProject = project(22L, neverScannedSystem.getId(), "v1");
        AuditTaskMetaProjection oldSuccess = task(101L, overdueProject, AuditTask.TaskStatus.success, LocalDateTime.now().minusDays(45));
        ProjectFinding highFinding = finding(1001L, overdueProject, "open", "high", "fp-high",
                LocalDateTime.now().minusDays(50), oldSuccess.getId());
        ProjectFinding criticalFinding = finding(1002L, neverProject, "confirmed", "critical", "fp-critical",
                LocalDateTime.now().minusDays(3), null);

        when(systemRepository.findAll()).thenReturn(Arrays.asList(overdueSystem, neverScannedSystem));
        when(projectRepository.findBySystemIdIn(anyList())).thenReturn(Arrays.asList(overdueProject, neverProject));
        when(auditTaskRepository.findMetaByProjectIdIn(anyList())).thenReturn(Collections.singletonList(oldSuccess));
        when(projectFindingRepository.findByProject_IdIn(anyList())).thenReturn(Arrays.asList(highFinding, criticalFinding));

        SystemScanHealthDto result = service.query(null, null, null, null,
                null, null, null, null, null, 30, "risk_desc", 1, 20);

        assertEquals(2, result.getSummary().getTotalSystems());
        assertEquals(1, result.getSummary().getNeverScannedSystems());
        assertEquals(2, result.getSummary().getOverdueSystems());
        assertEquals(2, result.getSummary().getSystemsWithHighOpenFindings());
        assertEquals("never_scanned", result.getItems().get(0).getHealthStatus());
        assertEquals("overdue", result.getItems().get(1).getHealthStatus());
        assertEquals(45, result.getItems().get(1).getDaysSinceLastScan());
        assertTrue(result.getItems().get(1).getNewOpenFindingsInLastScan() > 0);
        verify(auditTaskRepository, never()).findByProjectIdIn(anyList());
        verify(auditTaskRepository, never()).findAll();
    }

    @Test
    void queryFiltersByMinimumDaysSinceLastScan() {
        System oldSystem = system(1L, "订单系统", "alice");
        System neverScannedSystem = system(2L, "支付系统", "bob");
        Project oldProject = project(11L, oldSystem.getId(), "v1");
        AuditTaskMetaProjection oldSuccess = task(101L, oldProject, AuditTask.TaskStatus.success, LocalDateTime.now().minusDays(31));

        when(systemRepository.findAll()).thenReturn(Arrays.asList(oldSystem, neverScannedSystem));
        when(projectRepository.findBySystemIdIn(anyList())).thenReturn(Collections.singletonList(oldProject));
        when(auditTaskRepository.findMetaByProjectIdIn(anyList())).thenReturn(Collections.singletonList(oldSuccess));
        when(projectFindingRepository.findByProject_IdIn(anyList())).thenReturn(Collections.emptyList());

        SystemScanHealthDto result = service.query(null, null, null, null,
                null, null, null, null, 30, 30, "days_desc", 1, 20);

        assertEquals(1, result.getPage().getTotal());
        assertEquals(oldSystem.getId(), result.getItems().get(0).getSystemId());
    }

    private System system(Long id, String name, String owner) {
        BusinessLine line = new BusinessLine();
        line.setId(7L);
        line.setName("核心业务");
        System system = new System();
        system.setId(id);
        system.setSystemName(name);
        system.setSystemShortName(name.substring(0, 2));
        system.setSystemOwner(owner);
        system.setRepositoryUrl("https://git.example/" + id);
        system.setBusinessLineEntity(line);
        return system;
    }

    private Project project(Long id, Long systemId, String version) {
        Project project = new Project();
        project.setId(id);
        project.setSystemId(systemId);
        project.setName("project-" + id);
        project.setVersion(version);
        project.setLanguage("java");
        project.setDetectionMethod("git");
        project.setCreateTime(LocalDateTime.now().minusDays(60));
        return project;
    }

    private AuditTaskMetaProjection task(Long id, Project project, AuditTask.TaskStatus status, LocalDateTime endTime) {
        AuditTaskMetaProjection task = mock(AuditTaskMetaProjection.class);
        when(task.getId()).thenReturn(id);
        when(task.getProjectId()).thenReturn(project.getId());
        when(task.getStatus()).thenReturn(status);
        lenient().when(task.getStartTime()).thenReturn(endTime.minusMinutes(10));
        when(task.getEndTime()).thenReturn(endTime);
        lenient().when(task.getName()).thenReturn("scan-" + id);
        lenient().when(task.getScanType()).thenReturn(AuditTask.ScanType.STATIC);
        lenient().when(task.getProgressPercent()).thenReturn(100);
        return task;
    }

    private ProjectFinding finding(Long id,
                                   Project project,
                                   String status,
                                   String severity,
                                   String fingerprint,
                                   LocalDateTime firstSeenAt,
                                   Long firstSeenTaskId) {
        ProjectFinding finding = new ProjectFinding();
        finding.setId(id);
        finding.setProject(project);
        finding.setKind("sast");
        finding.setStatus(status);
        finding.setSeverity(severity);
        finding.setFingerprint(fingerprint);
        finding.setFirstSeenAt(firstSeenAt);
        finding.setFirstSeenTaskId(firstSeenTaskId);
        finding.setCreatedAt(firstSeenAt);
        finding.setUpdatedAt(firstSeenAt);
        return finding;
    }
}
