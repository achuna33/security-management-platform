package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ComponentScanDiffServiceTest {

    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private AuditTaskRepository auditTaskRepository;

    private ComponentScanDiffService diffService;

    @BeforeEach
    void setUp() {
        diffService = new ComponentScanDiffService(componentVulnerabilityRepository, auditTaskRepository);
    }

    @Test
    void diff_reportsAddedAndFixed() {
        when(auditTaskRepository.findById(1L)).thenReturn(Optional.of(successTask(1L, 42L)));
        when(auditTaskRepository.findById(2L)).thenReturn(Optional.of(successTask(2L, 42L)));
        when(componentVulnerabilityRepository.findByAuditTaskId(1L))
                .thenReturn(Collections.singletonList(vuln(10L, "log4j-core", "2.14.1", "CVE-OLD")));
        when(componentVulnerabilityRepository.findByAuditTaskId(2L))
                .thenReturn(Arrays.asList(
                        vuln(11L, "log4j-core", "2.17.1", "CVE-NEW"),
                        vuln(12L, "log4j-core", "2.14.1", "CVE-OLD")));

        Map<String, Object> result = diffService.diff(42L, 1L, 2L);
        assertEquals(1, result.get("addedCount"));
        assertEquals(0, result.get("fixedCount"));
        assertEquals(1, result.get("unchangedCount"));
    }

    @Test
    void diff_rejectsTasksFromDifferentEngines() {
        AuditTask base = successTask(1L, 42L);
        base.setEngine("INTERNAL");
        AuditTask target = successTask(2L, 42L);
        target.setEngine("JAVA_DEEP");
        when(auditTaskRepository.findById(1L)).thenReturn(Optional.of(base));
        when(auditTaskRepository.findById(2L)).thenReturn(Optional.of(target));

        ComponentScanDiffService.ComponentScanDiffException error = assertThrows(
                ComponentScanDiffService.ComponentScanDiffException.class,
                () -> diffService.diff(42L, 1L, 2L));

        assertEquals(400, error.getStatus());
    }

    private AuditTask successTask(Long id, Long projectId) {
        Project project = new Project();
        project.setId(projectId);
        AuditTask task = new AuditTask();
        task.setId(id);
        task.setProject(project);
        task.setStatus(AuditTask.TaskStatus.success);
        return task;
    }

    private ComponentVulnerability vuln(Long id, String artifact, String version, String vulnId) {
        ProjectComponent component = new ProjectComponent();
        component.setEcosystem("Maven");
        component.setPackageName("org.apache.logging.log4j:" + artifact);
        component.setVersion(version);
        ComponentVulnerability vuln = new ComponentVulnerability();
        vuln.setId(id);
        vuln.setVulnId(vulnId);
        vuln.setComponent(component);
        vuln.setSeverity("HIGH");
        vuln.setStatus("open");
        return vuln;
    }
}
