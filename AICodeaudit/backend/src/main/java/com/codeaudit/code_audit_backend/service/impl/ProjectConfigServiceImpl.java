package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.agent.SecurityAgentModules;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineLanguageSupport;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.config.CallGraphSettingsDefaults;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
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
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

@Slf4j
@Service
@RequiredArgsConstructor
public class ProjectConfigServiceImpl implements ProjectConfigService {

    private final ProjectConfigRepository projectConfigRepository;
    private final GitConfigRepository gitConfigRepository;
    private final ProjectRepository projectRepository;
    private final GitSourceService gitSourceService;
    private final UploadStorageCleanupService uploadStorageCleanupService;
    // ObjectProvider 延迟解析，避免 FindingMergeService -> ProjectService 与本服务形成构造器循环依赖
    private final ObjectProvider<FindingMergeService> findingMergeServiceProvider;

    @Override
    public ProjectConfigDTO getProjectConfigByProjectId(Long projectId) {
        ProjectConfig projectConfig = getProjectConfigEntityByProjectId(projectId);
        return convertToDTO(projectConfig);
    }

    @Override
    @Transactional
    public ProjectConfigDTO createOrUpdateProjectConfig(ProjectConfigDTO projectConfigDTO) {
        String normalizedLanguage = LanguageCodes.normalize(projectConfigDTO.getLanguage());
        String normalizedEngine = AnalysisEngineLanguageSupport.resolveEngineForLanguage(
                projectConfigDTO.getEngine(), normalizedLanguage);
        projectConfigDTO.setLanguage(normalizedLanguage);
        projectConfigDTO.setEngine(normalizedEngine);

        ProjectConfig existingConfig = projectConfigRepository.findByProjectId(projectConfigDTO.getProjectId());
        String previousEngine = existingConfig != null ? existingConfig.getEngine() : null;
        ProjectConfig projectConfig;

        if (existingConfig != null) {
            updateEntityFromDTO(existingConfig, projectConfigDTO);
            projectConfig = projectConfigRepository.save(existingConfig);
        } else {
            projectConfig = convertToEntity(projectConfigDTO);
            projectConfig = projectConfigRepository.save(projectConfig);
        }

        syncProjectFromConfig(projectConfigDTO.getProjectId(), projectConfigDTO, true);
        retireFindingsIfEngineSwitched(projectConfigDTO.getProjectId(), previousEngine, projectConfig.getEngine());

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

    private void syncProjectFromConfig(Long projectId, ProjectConfigDTO projectConfigDTO, boolean configCompleted) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new RuntimeException("Project not found with id: " + projectId));
        if (StringUtils.hasText(projectConfigDTO.getLanguage())) {
            project.setLanguage(projectConfigDTO.getLanguage());
        }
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
        dto.setScanDependencies(Boolean.TRUE.equals(projectConfig.getScanComponentVulnerabilities()));
        dto.setSdkSourceSearchEnabled(Boolean.TRUE.equals(projectConfig.getSdkSourceSearchEnabled()));
        dto.setForceGitRefresh(Boolean.TRUE.equals(projectConfig.getForceGitRefresh()));
        dto.setScanComponentVulnerabilities(Boolean.TRUE.equals(projectConfig.getScanComponentVulnerabilities()));
        dto.setAiAuditConfidenceThreshold(normalizeAiAuditThreshold(projectConfig.getAiAuditConfidenceThreshold()));
        dto.setAiAuditEnabled(!Boolean.FALSE.equals(projectConfig.getAiAuditEnabled()));
        dto.setAiAuditModel(projectConfig.getAiAuditModel());
        dto.setAiRagModel(projectConfig.getAiRagModel());
        dto.setAiEmbeddingModel(projectConfig.getAiEmbeddingModel());
        dto.setSecurityAgentEnabled(Boolean.TRUE.equals(projectConfig.getSecurityAgentEnabled()));
        dto.setSecurityAgentAutoRun(Boolean.TRUE.equals(projectConfig.getSecurityAgentAutoRun()));
        dto.setSecurityAgentModules(SecurityAgentModules.normalizeCsv(projectConfig.getSecurityAgentModules()));
        dto.setSecurityAgentRunMode(SecurityAgentModules.normalizeRunMode(projectConfig.getSecurityAgentRunMode()));
        dto.setSecurityAgentConfidenceThreshold(projectConfig.getSecurityAgentConfidenceThreshold());
        dto.setSecurityAgentSyncToVulnOps(
                Boolean.TRUE.equals(projectConfig.getSecurityAgentSyncToVulnOps()));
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
        projectConfig.setLanguage(LanguageCodes.normalize(projectConfigDTO.getLanguage()));
        projectConfig.setEngine(AnalysisEngineLanguageSupport.resolveEngineForLanguage(
                projectConfigDTO.getEngine(), projectConfigDTO.getLanguage()));
        projectConfig.setSecurityLevel(projectConfigDTO.getSecurityLevel());
        projectConfig.setSendEmail(projectConfigDTO.getSendEmail());
        projectConfig.setDetectionMethod(projectConfigDTO.getDetectionMethod());
        if (isGitPullMethod(projectConfigDTO.getDetectionMethod())) {
            GitConfig previousGitConfig = null;
            if (projectConfig.getGitConfigId() != null) {
                previousGitConfig = gitConfigRepository.findById(projectConfig.getGitConfigId()).orElse(null);
            }
            GitConfig nextGitConfig = buildGitConfig(projectConfigDTO);
            boolean shouldRefreshGitSource = shouldRefreshGitSource(projectConfig, projectConfigDTO, previousGitConfig,
                    nextGitConfig);
            Long gitConfigId = saveOrUpdateGitConfig(projectConfig, nextGitConfig);
            projectConfig.setGitConfigId(gitConfigId);
            if (shouldRefreshGitSource) {
                String packageFilename = gitSourceService.fetchAndPackage(
                        projectConfigDTO.getProjectId(),
                        projectConfigDTO.getGitUrl(),
                        projectConfigDTO.getGitBranch(),
                        projectConfigDTO.getCredentialId()
                );
                projectConfig.setFileUuid(packageFilename);
            }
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
        if (projectConfigDTO.getSdkSourceSearchEnabled() != null) {
            projectConfig.setSdkSourceSearchEnabled(
                    Boolean.TRUE.equals(projectConfigDTO.getSdkSourceSearchEnabled()));
        }
        if (projectConfigDTO.getForceGitRefresh() != null) {
            projectConfig.setForceGitRefresh(Boolean.TRUE.equals(projectConfigDTO.getForceGitRefresh()));
        }
        if (projectConfigDTO.getScanComponentVulnerabilities() != null) {
            boolean enabled = Boolean.TRUE.equals(projectConfigDTO.getScanComponentVulnerabilities());
            projectConfig.setScanComponentVulnerabilities(enabled);
            projectConfig.setScanDependencies(enabled);
        }
        if (projectConfigDTO.getAiAuditConfidenceThreshold() != null) {
            projectConfig.setAiAuditConfidenceThreshold(normalizeAiAuditThreshold(
                    projectConfigDTO.getAiAuditConfidenceThreshold()));
        }
        if (projectConfigDTO.getAiAuditEnabled() != null) {
            projectConfig.setAiAuditEnabled(Boolean.TRUE.equals(projectConfigDTO.getAiAuditEnabled()));
        }
        // null = 请求未携带该字段（不重置）；空串 = 显式清除覆盖（回到跟随系统）
        if (projectConfigDTO.getAiAuditModel() != null) {
            projectConfig.setAiAuditModel(normalizeModelOverride(projectConfigDTO.getAiAuditModel()));
        }
        if (projectConfigDTO.getAiRagModel() != null) {
            projectConfig.setAiRagModel(normalizeModelOverride(projectConfigDTO.getAiRagModel()));
        }
        if (projectConfigDTO.getAiEmbeddingModel() != null) {
            projectConfig.setAiEmbeddingModel(normalizeModelOverride(projectConfigDTO.getAiEmbeddingModel()));
        }
        if (projectConfigDTO.getSecurityAgentEnabled() != null) {
            projectConfig.setSecurityAgentEnabled(Boolean.TRUE.equals(projectConfigDTO.getSecurityAgentEnabled()));
        }
        if (projectConfigDTO.getSecurityAgentAutoRun() != null) {
            projectConfig.setSecurityAgentAutoRun(Boolean.TRUE.equals(projectConfigDTO.getSecurityAgentAutoRun()));
        }
        if (StringUtils.hasText(projectConfigDTO.getSecurityAgentModules())) {
            projectConfig.setSecurityAgentModules(
                    SecurityAgentModules.normalizeCsv(projectConfigDTO.getSecurityAgentModules()));
        }
        if (StringUtils.hasText(projectConfigDTO.getSecurityAgentRunMode())) {
            projectConfig.setSecurityAgentRunMode(
                    SecurityAgentModules.normalizeRunMode(projectConfigDTO.getSecurityAgentRunMode()));
        }
        if (projectConfigDTO.getSecurityAgentConfidenceThreshold() != null) {
            projectConfig.setSecurityAgentConfidenceThreshold(Math.max(0D,
                    Math.min(1D, projectConfigDTO.getSecurityAgentConfidenceThreshold())));
        }
        if (projectConfigDTO.getSecurityAgentSyncToVulnOps() != null) {
            projectConfig.setSecurityAgentSyncToVulnOps(
                    Boolean.TRUE.equals(projectConfigDTO.getSecurityAgentSyncToVulnOps()));
        }
        projectConfig.setUnzipFileBlacklist(projectConfigDTO.getUnzipFileBlacklist());
    }

    private boolean isGitPullMethod(String detectionMethod) {
        return "Git拉取".equals(detectionMethod);
    }

    /**
     * 引擎切换后，老引擎的 open/confirmed 台账不会再被新引擎扫描收敛
     * （FindingMergeService.sameComparableScope 会跳过跨引擎比较），这里统一转为疑似已修复，
     * 避免老问题在漏洞运营看板中永久悬空。失败不影响配置保存。
     */
    private void retireFindingsIfEngineSwitched(Long projectId, String previousEngine, String nextEngine) {
        if (!StringUtils.hasText(previousEngine) || !StringUtils.hasText(nextEngine)) {
            return;
        }
        String previous = AnalysisEngineCodes.normalize(previousEngine);
        String next = AnalysisEngineCodes.normalize(nextEngine);
        if (previous.equals(next)) {
            return;
        }
        try {
            findingMergeServiceProvider.getObject().retireEngineFindings(
                    projectId, previous, next, "engine_switch");
        } catch (Exception ex) {
            log.warn("Retire findings after engine switch failed projectId={} {} -> {}: {}",
                    projectId, previous, next, ex.getMessage());
        }
    }

    private GitConfig buildGitConfig(ProjectConfigDTO projectConfigDTO) {
        String gitUrl = projectConfigDTO.getGitUrl();
        if (!StringUtils.hasText(gitUrl)) {
            throw new IllegalArgumentException("Git拉取方式必须填写Git仓库地址");
        }
        String gitBranch = StringUtils.hasText(projectConfigDTO.getGitBranch())
                ? projectConfigDTO.getGitBranch().trim()
                : "main";
        GitConfig gitConfig = new GitConfig();
        gitConfig.setId(projectConfigDTO.getGitConfigId());
        gitConfig.setRepoUrl(gitUrl.trim());
        gitConfig.setBranchName(gitBranch);
        gitConfig.setCredentialId(projectConfigDTO.getCredentialId());
        return gitConfig;
    }

    private Long saveOrUpdateGitConfig(ProjectConfig projectConfig, GitConfig gitConfig) {
        if (projectConfig.getGitConfigId() != null) {
            gitConfig.setId(projectConfig.getGitConfigId());
            GitConfig existingGitConfig = gitConfigRepository.findById(projectConfig.getGitConfigId()).orElse(null);
            if (existingGitConfig != null
                    && safeEquals(existingGitConfig.getRepoUrl(), gitConfig.getRepoUrl())
                    && safeEquals(existingGitConfig.getBranchName(), gitConfig.getBranchName())
                    && safeEquals(existingGitConfig.getCredentialId(), gitConfig.getCredentialId())) {
                return existingGitConfig.getId();
            }
        }
        return gitConfigRepository.save(gitConfig).getId();
    }

    private boolean shouldRefreshGitSource(ProjectConfig projectConfig, ProjectConfigDTO projectConfigDTO,
            GitConfig previousGitConfig, GitConfig nextGitConfig) {
        if (Boolean.TRUE.equals(projectConfigDTO.getForceGitRefresh())) {
            return true;
        }
        if (projectConfig.getGitConfigId() == null) {
            return true;
        }
        if (previousGitConfig == null) {
            return true;
        }
        if (nextGitConfig == null) {
            return true;
        }
        return !StringUtils.hasText(projectConfig.getFileUuid())
                || !safeEquals(previousGitConfig.getRepoUrl(), nextGitConfig.getRepoUrl())
                || !safeEquals(previousGitConfig.getBranchName(), nextGitConfig.getBranchName())
                || !safeEquals(previousGitConfig.getCredentialId(), nextGitConfig.getCredentialId());
    }

    private boolean safeEquals(Object left, Object right) {
        if (left == null) {
            return right == null;
        }
        return left.equals(right);
    }

    /** AI 审计准入阈值归一化：null → 0.5（Web 入口基准可信度），再 clamp 到 [0,1]。 */
    public static double normalizeAiAuditThreshold(Double value) {
        double threshold = value != null ? value.doubleValue() : 0.5D;
        return Math.max(0D, Math.min(1D, threshold));
    }

    /** 项目级模型覆盖归一化：trim 后空白视为 null（跟随系统绑定）。 */
    public static String normalizeModelOverride(String value) {
        if (value == null || value.trim().isEmpty()) {
            return null;
        }
        return value.trim();
    }
}
