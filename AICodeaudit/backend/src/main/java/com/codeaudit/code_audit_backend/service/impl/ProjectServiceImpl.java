package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.ProjectDTO;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.FindingActivityLogRepository;
import com.codeaudit.code_audit_backend.repository.FindingCommentRepository;
import com.codeaudit.code_audit_backend.repository.GitConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.ScanResultRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsSystemSyncService;
import com.codeaudit.code_audit_backend.component.SbomBuildService;
import com.codeaudit.code_audit_backend.finding.FindingStatus;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.ProjectDeletionCleanupService;
import com.codeaudit.code_audit_backend.scan.ProjectGraphMutationGuard;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class ProjectServiceImpl implements ProjectService {

    private static final List<String> UNFIXED_FINDING_STATUSES = Arrays.asList(
            FindingStatus.OPEN.getValue(),
            FindingStatus.CONFIRMED.getValue());

    private final ProjectRepository projectRepository;
    private final ProjectConfigRepository projectConfigRepository;
    private final GitConfigRepository gitConfigRepository;
    private final ProjectDeletionCleanupService projectDeletionCleanupService;
    private final ScanResultRepository scanResultRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final ProjectComponentRepository projectComponentRepository;
    private final SbomBuildService sbomBuildService;
    private final ProjectFindingRepository projectFindingRepository;
    private final FindingActivityLogRepository findingActivityLogRepository;
    private final FindingCommentRepository findingCommentRepository;
    private final ObjectProvider<VulnOpsSystemSyncService> vulnOpsSystemSyncServiceProvider;
    private final ProjectGraphMutationGuard projectGraphMutationGuard;

    @Override
    public List<ProjectDTO> getAllProjects() {
        List<Project> projects = projectRepository.findAll();
        Set<Long> projectsWithUnfixedFindings = findProjectsWithUnfixedFindings(projects);
        return projects.stream()
                .map(project -> convertToDTO(
                        project, projectsWithUnfixedFindings.contains(project.getId())))
                .collect(Collectors.toList());
    }

    @Override
    public List<ProjectDTO> getProjectsBySystemId(Long systemId) {
        List<Project> projects = projectRepository.findBySystemId(systemId);
        Set<Long> projectsWithUnfixedFindings = findProjectsWithUnfixedFindings(projects);
        return projects.stream()
                .map(project -> convertToDTO(
                        project, projectsWithUnfixedFindings.contains(project.getId())))
                .collect(Collectors.toList());
    }

    @Override
    public ProjectDTO getProjectById(Long id) {
        Project project = getProjectEntityById(id);
        return convertToDTO(project, hasUnfixedFindings(id));
    }

    @Override
    public ProjectDTO createProject(ProjectDTO projectDTO) {
        // 检查是否存在相同的项目（相同的 systemId 和 version）
        Project existingProject = projectRepository.findBySystemIdAndVersion(projectDTO.getSystemId(), projectDTO.getVersion());
        if (existingProject != null) {
            // 如果存在相同的项目，返回已存在的项目
            return convertToDTO(existingProject, hasUnfixedFindings(existingProject.getId()));
        }
        Project project = convertToEntity(projectDTO);
        Project savedProject = projectRepository.save(project);
        triggerVulnOpsSystemSync(savedProject.getSystemId());
        return convertToDTO(savedProject, hasUnfixedFindings(savedProject.getId()));
    }

    @Override
    public ProjectDTO updateProject(Long id, ProjectDTO projectDTO) {
        Project existingProject = getProjectEntityById(id);
        Long oldSystemId = existingProject.getSystemId();
        updateEntityFromDTO(existingProject, projectDTO);
        Project updatedProject = projectRepository.save(existingProject);
        triggerVulnOpsSystemSync(updatedProject.getSystemId());
        if (oldSystemId != null && !oldSystemId.equals(updatedProject.getSystemId())) {
            triggerVulnOpsSystemSync(oldSystemId);
        }
        return convertToDTO(updatedProject, hasUnfixedFindings(updatedProject.getId()));
    }

    @Override
    @Transactional
    public void deleteProject(Long id) {
        projectGraphMutationGuard.assertProjectIdle(id);
        try (ProjectGraphMutationGuard.Lease ignored =
                     projectGraphMutationGuard.acquireProject(id)) {
            Project project = getProjectEntityById(id);
            Long systemId = project.getSystemId();
            // MySQL：先删子表再删 projects（Hibernate 生成的 FK 通常无 ON DELETE CASCADE）
            findingActivityLogRepository.deleteByProjectId(id);
            findingCommentRepository.deleteByProjectId(id);
            projectFindingRepository.deleteByProjectId(id);
            scanResultRepository.deleteByProjectId(id);
            vulnerabilityRepository.deleteByProjectId(id);
            sbomBuildService.deleteByProjectId(id);
            componentVulnerabilityRepository.deleteByProject_Id(id);
            projectComponentRepository.deleteByProject_Id(id);
            projectDeletionCleanupService.purgeProjectArtifacts(id);
            auditTaskRepository.deleteByProjectId(id);
            ProjectConfig projectConfig = projectConfigRepository.findByProjectId(id);
            if (projectConfig != null) {
                Long gitConfigId = projectConfig.getGitConfigId();
                projectConfigRepository.delete(projectConfig);
                if (gitConfigId != null) {
                    gitConfigRepository.deleteById(gitConfigId);
                }
            }
            projectRepository.delete(project);
            triggerVulnOpsSystemSync(systemId);
        }
    }

    @Override
    @Transactional
    public void deleteAllProjects() {
        List<Long> projectIds = projectRepository.findAll().stream()
                .map(Project::getId)
                .collect(Collectors.toList());
        for (Long projectId : projectIds) {
            if (projectId != null) {
                deleteProject(projectId);
            }
        }
    }

    @Override
    public Project getProjectEntityById(Long id) {
        return projectRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Project not found with id: " + id));
    }

    @Override
    public void updateProjectConfigCompleted(Long projectId, boolean configCompleted) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new RuntimeException("Project not found with id: " + projectId));
        project.setConfigCompleted(configCompleted);
        projectRepository.save(project);
    }

    @Override
    public void updateProjectAuditCompleted(Long projectId, boolean auditCompleted) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new RuntimeException("Project not found with id: " + projectId));
        project.setAuditCompleted(auditCompleted);
        projectRepository.save(project);
    }

    private ProjectDTO convertToDTO(Project project, boolean hasUnfixedFindings) {
        ProjectDTO dto = new ProjectDTO();
        dto.setId(project.getId());
        dto.setName(project.getName());
        dto.setSystemId(project.getSystemId());
        dto.setVersion(project.getVersion());
        dto.setDescription(project.getDescription());
        dto.setLanguage(project.getLanguage());
        dto.setDetectionMethod(project.getDetectionMethod());
        dto.setConfigCompleted(project.getConfigCompleted());
        dto.setAuditCompleted(project.getAuditCompleted());
        dto.setHasUnfixedVulnerabilities(hasUnfixedFindings);
        dto.setStatus(project.getStatus().name());
        dto.setCreateTime(project.getCreateTime());
        dto.setUpdateTime(project.getUpdateTime());
        return dto;
    }

    private Set<Long> findProjectsWithUnfixedFindings(List<Project> projects) {
        List<Long> projectIds = projects.stream()
                .map(Project::getId)
                .filter(java.util.Objects::nonNull)
                .collect(Collectors.toList());
        if (projectIds.isEmpty()) {
            return Collections.emptySet();
        }
        return new HashSet<Long>(projectFindingRepository.findProjectIdsWithStatuses(
                projectIds, UNFIXED_FINDING_STATUSES));
    }

    private boolean hasUnfixedFindings(Long projectId) {
        if (projectId == null) {
            return false;
        }
        return !projectFindingRepository.findProjectIdsWithStatuses(
                Collections.singletonList(projectId), UNFIXED_FINDING_STATUSES).isEmpty();
    }

    private Project convertToEntity(ProjectDTO projectDTO) {
        Project project = new Project();
        updateEntityFromDTO(project, projectDTO);
        return project;
    }

    private void updateEntityFromDTO(Project project, ProjectDTO projectDTO) {
        project.setName(projectDTO.getName());
        project.setSystemId(projectDTO.getSystemId());
        project.setVersion(projectDTO.getVersion());
        project.setDescription(projectDTO.getDescription());
        project.setLanguage(projectDTO.getLanguage());
        project.setDetectionMethod(projectDTO.getDetectionMethod());
        if (projectDTO.getConfigCompleted() != null) {
            project.setConfigCompleted(projectDTO.getConfigCompleted());
        }
        if (projectDTO.getAuditCompleted() != null) {
            project.setAuditCompleted(projectDTO.getAuditCompleted());
        }
        if (projectDTO.getHasUnfixedVulnerabilities() != null) {
            project.setHasUnfixedVulnerabilities(projectDTO.getHasUnfixedVulnerabilities());
        }
        if (projectDTO.getStatus() != null) {
            try {
                project.setStatus(Project.ProjectStatus.valueOf(projectDTO.getStatus()));
            } catch (IllegalArgumentException e) {
                // 如果状态值无效，使用默认值
                project.setStatus(Project.ProjectStatus.active);
            }
        }
    }

    private void triggerVulnOpsSystemSync(Long systemId) {
        if (systemId == null) {
            return;
        }
        VulnOpsSystemSyncService syncService = vulnOpsSystemSyncServiceProvider.getIfAvailable();
        if (syncService != null) {
            syncService.syncIfEnabled(systemId);
        }
    }
}
