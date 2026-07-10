package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.config.CallGraphSettingsDefaults;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.model.GitConfig;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.GitConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.GitSourceService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.UploadStorageCleanupService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

@Service
@RequiredArgsConstructor
public class ProjectConfigServiceImpl implements ProjectConfigService {

    private final ProjectConfigRepository projectConfigRepository;
    private final GitConfigRepository gitConfigRepository;
    private final ProjectRepository projectRepository;
    private final GitSourceService gitSourceService;
    private final UploadStorageCleanupService uploadStorageCleanupService;

    @Override
    public ProjectConfigDTO getProjectConfigByProjectId(Long projectId) {
        ProjectConfig projectConfig = getProjectConfigEntityByProjectId(projectId);
        return convertToDTO(projectConfig);
    }

    @Override
    public ProjectConfigDTO createOrUpdateProjectConfig(ProjectConfigDTO projectConfigDTO) {
        ProjectConfig existingConfig = projectConfigRepository.findByProjectId(projectConfigDTO.getProjectId());
        ProjectConfig projectConfig;

        if (existingConfig != null) {
            updateEntityFromDTO(existingConfig, projectConfigDTO);
            projectConfig = projectConfigRepository.save(existingConfig);
        } else {
            projectConfig = convertToEntity(projectConfigDTO);
            projectConfig = projectConfigRepository.save(projectConfig);
        }

        updateProjectConfigCompleted(projectConfigDTO.getProjectId(), true);

        return convertToDTO(projectConfig);
    }

    @Override
    public void deleteProjectConfigByProjectId(Long projectId) {
        ProjectConfig projectConfig = getProjectConfigEntityByProjectId(projectId);
        Long gitConfigId = projectConfig.getGitConfigId();
        uploadStorageCleanupService.purgeProjectStorage(projectId);
        projectConfigRepository.delete(projectConfig);
        if (gitConfigId != null) {
            gitConfigRepository.deleteById(gitConfigId);
        }
        updateProjectConfigCompleted(projectId, false);
    }

    private void updateProjectConfigCompleted(Long projectId, boolean configCompleted) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new RuntimeException("Project not found with id: " + projectId));
        project.setConfigCompleted(configCompleted);
        projectRepository.save(project);
    }

    @Override
    public ProjectConfig getProjectConfigEntityByProjectId(Long projectId) {
        return projectConfigRepository.findByProjectId(projectId);
    }

    private ProjectConfigDTO convertToDTO(ProjectConfig projectConfig) {
        if (projectConfig == null) {
            return null;
        }
        
        ProjectConfigDTO dto = new ProjectConfigDTO();
        dto.setId(projectConfig.getId());
        dto.setProjectId(projectConfig.getProjectId());
        dto.setProjectName(projectConfig.getProjectName());
        dto.setSystemId(projectConfig.getSystemId());
        dto.setVersion(projectConfig.getVersion());
        dto.setLanguage(projectConfig.getLanguage());
        dto.setEngine(projectConfig.getEngine());
        dto.setSecurityLevel(projectConfig.getSecurityLevel());
        dto.setSendEmail(projectConfig.getSendEmail());
        dto.setDetectionMethod(projectConfig.getDetectionMethod());
        dto.setGitConfigId(projectConfig.getGitConfigId());
        if (projectConfig.getGitConfigId() != null) {
            gitConfigRepository.findById(projectConfig.getGitConfigId()).ifPresent(gitConfig -> {
                dto.setGitUrl(gitConfig.getRepoUrl());
                dto.setGitBranch(gitConfig.getBranchName());
                dto.setCredentialId(gitConfig.getCredentialId());
            });
        }
        dto.setFileUuid(projectConfig.getFileUuid());
        dto.setCreateTime(projectConfig.getCreateTime());
        dto.setUpdateTime(projectConfig.getUpdateTime());
        dto.setDefaultScanMode(projectConfig.getDefaultScanMode());
        dto.setFirstScanCompleted(projectConfig.getFirstScanCompleted());
        dto.setScanDependencies(Boolean.TRUE.equals(projectConfig.getScanDependencies()));
        dto.setScanComponentVulnerabilities(Boolean.TRUE.equals(projectConfig.getScanComponentVulnerabilities()));
        dto.setUnzipFileBlacklist(projectConfig.getUnzipFileBlacklist());
        return dto;
    }

    private ProjectConfig convertToEntity(ProjectConfigDTO projectConfigDTO) {
        ProjectConfig projectConfig = new ProjectConfig();
        updateEntityFromDTO(projectConfig, projectConfigDTO);
        return projectConfig;
    }

    private void updateEntityFromDTO(ProjectConfig projectConfig, ProjectConfigDTO projectConfigDTO) {
        projectConfig.setProjectId(projectConfigDTO.getProjectId());
        projectConfig.setProjectName(projectConfigDTO.getProjectName());
        projectConfig.setSystemId(projectConfigDTO.getSystemId());
        projectConfig.setVersion(projectConfigDTO.getVersion());
        projectConfig.setLanguage(projectConfigDTO.getLanguage());
        projectConfig.setEngine(projectConfigDTO.getEngine());
        projectConfig.setSecurityLevel(projectConfigDTO.getSecurityLevel());
        projectConfig.setSendEmail(projectConfigDTO.getSendEmail());
        projectConfig.setDetectionMethod(projectConfigDTO.getDetectionMethod());
        if (isGitPullMethod(projectConfigDTO.getDetectionMethod())) {
            projectConfig.setGitConfigId(saveOrUpdateGitConfig(projectConfig, projectConfigDTO));
            String packageFilename = gitSourceService.fetchAndPackage(
                    projectConfigDTO.getProjectId(),
                    projectConfigDTO.getGitUrl(),
                    projectConfigDTO.getGitBranch(),
                    projectConfigDTO.getCredentialId()
            );
            projectConfig.setFileUuid(packageFilename);
        } else {
            projectConfig.setGitConfigId(null);
            projectConfig.setFileUuid(projectConfigDTO.getFileUuid());
        }
        if (StringUtils.hasText(projectConfigDTO.getDefaultScanMode())) {
            String mode = CallGraphSettingsDefaults.normalizeScanMode(projectConfigDTO.getDefaultScanMode());
            if (!ScanOptions.MODE_AUTO.equals(mode)) {
                projectConfig.setDefaultScanMode(mode);
            }
        }
        projectConfig.setScanDependencies(Boolean.TRUE.equals(projectConfigDTO.getScanDependencies()));
        projectConfig.setScanComponentVulnerabilities(
                Boolean.TRUE.equals(projectConfigDTO.getScanComponentVulnerabilities()));
        projectConfig.setUnzipFileBlacklist(projectConfigDTO.getUnzipFileBlacklist());
    }

    private boolean isGitPullMethod(String detectionMethod) {
        return "Git拉取".equals(detectionMethod);
    }

    private Long saveOrUpdateGitConfig(ProjectConfig projectConfig, ProjectConfigDTO projectConfigDTO) {
        String gitUrl = projectConfigDTO.getGitUrl();
        if (!StringUtils.hasText(gitUrl)) {
            throw new IllegalArgumentException("Git拉取方式必须填写Git仓库地址");
        }
        String gitBranch = StringUtils.hasText(projectConfigDTO.getGitBranch())
                ? projectConfigDTO.getGitBranch().trim()
                : "main";
        GitConfig gitConfig = null;
        if (projectConfig.getGitConfigId() != null) {
            gitConfig = gitConfigRepository.findById(projectConfig.getGitConfigId()).orElse(null);
        }
        if (gitConfig == null && projectConfigDTO.getGitConfigId() != null) {
            gitConfig = gitConfigRepository.findById(projectConfigDTO.getGitConfigId()).orElse(null);
        }
        if (gitConfig == null) {
            gitConfig = new GitConfig();
        }

        gitConfig.setRepoUrl(gitUrl.trim());
        gitConfig.setBranchName(gitBranch);
        gitConfig.setCredentialId(projectConfigDTO.getCredentialId());
        return gitConfigRepository.save(gitConfig).getId();
    }
}
