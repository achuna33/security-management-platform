package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.ProjectDTO;
import com.codeaudit.code_audit_backend.finding.FindingStatus;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ProjectServiceImplTest {

    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private ProjectFindingRepository projectFindingRepository;

    @InjectMocks
    private ProjectServiceImpl service;

    @Test
    void derivesUnfixedFlagFromActiveFindingsInsteadOfStoredProjectValue() {
        Project activeProject = project(11L, false);
        Project clearedProject = project(12L, true);
        when(projectRepository.findBySystemId(7L))
                .thenReturn(Arrays.asList(activeProject, clearedProject));
        when(projectFindingRepository.findProjectIdsWithStatuses(anyList(), anyList()))
                .thenReturn(Collections.singletonList(11L));

        List<ProjectDTO> result = service.getProjectsBySystemId(7L);

        assertEquals(2, result.size());
        assertTrue(Boolean.TRUE.equals(result.get(0).getHasUnfixedVulnerabilities()));
        assertFalse(Boolean.TRUE.equals(result.get(1).getHasUnfixedVulnerabilities()));

        ArgumentCaptor<List<Long>> projectIds = ArgumentCaptor.forClass(List.class);
        ArgumentCaptor<List<String>> statuses = ArgumentCaptor.forClass(List.class);
        verify(projectFindingRepository).findProjectIdsWithStatuses(
                projectIds.capture(), statuses.capture());
        assertEquals(Arrays.asList(11L, 12L), projectIds.getValue());
        assertEquals(Arrays.asList(
                FindingStatus.OPEN.getValue(),
                FindingStatus.CONFIRMED.getValue()), statuses.getValue());
    }

    private Project project(Long id, boolean storedHasUnfixedVulnerabilities) {
        Project project = new Project();
        project.setId(id);
        project.setSystemId(7L);
        project.setName("demo-" + id);
        project.setVersion("v" + id);
        project.setLanguage("java");
        project.setDetectionMethod("本地上传");
        project.setConfigCompleted(true);
        project.setAuditCompleted(true);
        project.setHasUnfixedVulnerabilities(storedHasUnfixedVulnerabilities);
        project.setStatus(Project.ProjectStatus.active);
        return project;
    }
}
