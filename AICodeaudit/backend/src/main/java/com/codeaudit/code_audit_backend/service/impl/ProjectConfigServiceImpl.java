package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.agent.SecurityAgentModules;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineLanguageSupport;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.config.CallGraphSettingsDefaults;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.model.GitConfig;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.GitConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.GitSourceService;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.SvnSourceService;
import com.codeaudit.code_audit_backend.service.UploadStorageCleanupService;
import com.codeaudit.code_audit_backend.service.UploadedDependencyPackageService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

@Slf4j
@Service
@RequiredArgsConstructor
public class ProjectConfigServiceImpl implements ProjectConfigService {

    private final ProjectConfigRepository projectConfigRepository;
    private final GitConfigRepository gitConfigRepository;
    private final ProjectRepository projectRepository;
    private final GitSourceService gitSourceService;
    private final com.codeaudit.code_audit_backend.service.SvnSourceService svnSourceService;
    private final UploadedDependencyPackageService uploadedDependencyPackageService;
    private final UploadStorageCleanupService uploadStorageCleanupService;
    // ObjectProvider 延迟解析，避免 FindingMergeService -> ProjectService 与本服务形成构造器循环依赖
    private final ObjectProvider<FindingMergeService> findingMergeServiceProvider;
    // 制品登记表（只读）：保存时判断请求携带的制品是不是项目最近上传的，见 resolvePackageToBind
    @Autowired(required = false)
    private FileInfoService fileInfoService;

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
        List<String> sourceSyncWarnings = new ArrayList<>();

        if (existingConfig != null) {
            updateEntityFromDTO(existingConfig, projectConfigDTO, sourceSyncWarnings);
            projectConfig = projectConfigRepository.save(existingConfig);
        } else {
            projectConfig = convertToEntity(projectConfigDTO, sourceSyncWarnings);
            projectConfig = projectConfigRepository.save(projectConfig);
        }

        syncProjectFromConfig(projectConfigDTO.getProjectId(), projectConfigDTO, true);
        retireFindingsIfEngineSwitched(projectConfigDTO.getProjectId(), previousEngine, projectConfig.getEngine());

        ProjectConfigDTO result = convertToDTO(projectConfig);
        if (!sourceSyncWarnings.isEmpty()) {
            result.setSourceSyncWarning(String.join("；", sourceSyncWarnings));
        }
        return result;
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
        dto.setFetchDependencies(Boolean.TRUE.equals(projectConfig.getFetchDependencies()));
        dto.setAnalyzeDependencyCode(Boolean.TRUE.equals(projectConfig.getAnalyzeDependencyCode()));
        dto.setDependencyScanMode(normalizeDependencyScanMode(projectConfig.getDependencyScanMode()));
        dto.setDependencyCustomPatterns(projectConfig.getDependencyCustomPatterns());
        dto.setDepFetchFailures(projectConfig.getDepFetchFailures());
        dto.setAiAuditConfidenceThreshold(normalizeAiAuditThreshold(projectConfig.getAiAuditConfidenceThreshold()));
        dto.setAiAuditEnabled(!Boolean.FALSE.equals(projectConfig.getAiAuditEnabled()));
        // 巡检三态开关直传（NULL=继承 aiAuditEnabled，判定在 EntryPatrolAutoListener.patrolEnabledFor）——
        // 此处若把 NULL 归一成 FALSE 会让「默认自动巡检」的继承语义失效
        dto.setAiAuditEntryPatrolEnabled(projectConfig.getAiAuditEntryPatrolEnabled());
        dto.setAiAuditContractMode(com.codeaudit.code_audit_backend.audit.ai.evidence.AuditContractMode.parse(
                projectConfig.getAiAuditContractMode()).name());
        dto.setAiAuditShadowTokenBudget(com.codeaudit.code_audit_backend.audit.ai.evidence.AuditContractMode.shadowBudget(
                projectConfig.getAiAuditShadowTokenBudget()));
        dto.setAiAuditModel(projectConfig.getAiAuditModel());
        dto.setAiRagModel(projectConfig.getAiRagModel());
        dto.setAiEmbeddingModel(projectConfig.getAiEmbeddingModel());
        dto.setAiAuditFilterVulnTypes(projectConfig.getAiAuditFilterVulnTypes());
        dto.setAiAuditFilterSeverities(projectConfig.getAiAuditFilterSeverities());
        dto.setAiAuditFilterWebSource(projectConfig.getAiAuditFilterWebSource());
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

    private ProjectConfig convertToEntity(ProjectConfigDTO projectConfigDTO, List<String> sourceSyncWarnings) {
        ProjectConfig projectConfig = new ProjectConfig();
        updateEntityFromDTO(projectConfig, projectConfigDTO, sourceSyncWarnings);
        return projectConfig;
    }

    private void updateEntityFromDTO(ProjectConfig projectConfig, ProjectConfigDTO projectConfigDTO,
            List<String> sourceSyncWarnings) {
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
            boolean gitPointerChanged = shouldRefreshGitSource(projectConfig, projectConfigDTO, previousGitConfig,
                    nextGitConfig);
            boolean fetchDependencies = resolveFetchDependencies(projectConfig, projectConfigDTO);
            boolean dependenciesScopeFlipped = dependenciesFetchFlipped(projectConfig, projectConfigDTO);
            Long gitConfigId = saveOrUpdateGitConfig(projectConfig, nextGitConfig);
            projectConfig.setGitConfigId(gitConfigId);
            if (gitPointerChanged) {
                // Git 指针变化/首次配置/勾选强制刷新：同步拉取，Git 失败阻断保存（保存语义即"换源"）；
                // 依赖拉取为尽力语义——失败明细落库，进页气泡提示
                GitSourceService.GitFetchOutcome outcome = gitSourceService.fetchAndPackage(
                        projectConfigDTO.getProjectId(),
                        projectConfigDTO.getGitUrl(),
                        projectConfigDTO.getGitBranch(),
                        projectConfigDTO.getCredentialId(),
                        fetchDependencies,
                        Boolean.TRUE.equals(projectConfigDTO.getForceGitRefresh())
                );
                projectConfig.setFileUuid(outcome.getPackageFilename());
                projectConfig.setDepFetchFailures(serializeFailures(outcome.getDependencyFetchFailures()));
            } else if (dependenciesScopeFlipped) {
                // 仅依赖口径翻转（地址/分支/凭证未变）：源码树没变，优先用本地缓存重打包——
                // 不做多余的远程 git fetch，离线也能生效；本地缓存不可用再回退远程拉取。
                // 重打包失败保留旧源码包并回传告警，不阻断保存——否则开关永远落不了库，每次保存都会重试拉取
                try {
                    GitSourceService.GitFetchOutcome outcome;
                    try {
                        outcome = gitSourceService.repackageFromLocalCache(
                                projectConfigDTO.getProjectId(),
                                projectConfigDTO.getGitUrl(),
                                projectConfigDTO.getGitBranch(),
                                fetchDependencies);
                    } catch (GitSourceService.LocalCacheUnavailableException cacheEx) {
                        log.info("Git local source cache unavailable, fallback to remote fetch projectId={}: {}",
                                projectConfigDTO.getProjectId(), cacheEx.getMessage());
                        outcome = gitSourceService.fetchAndPackage(
                                projectConfigDTO.getProjectId(),
                                projectConfigDTO.getGitUrl(),
                                projectConfigDTO.getGitBranch(),
                                projectConfigDTO.getCredentialId(),
                                fetchDependencies,
                                Boolean.TRUE.equals(projectConfigDTO.getForceGitRefresh())
                        );
                    }
                    projectConfig.setFileUuid(outcome.getPackageFilename());
                    projectConfig.setDepFetchFailures(serializeFailures(outcome.getDependencyFetchFailures()));
                } catch (RuntimeException ex) {
                    log.warn("Git source repackage after dependency toggle failed, keep old package projectId={}: {}",
                            projectConfigDTO.getProjectId(), ex.getMessage());
                    sourceSyncWarnings.add("依赖开关变更后的源码重新打包失败，已保留原源码包（可勾选\"保存时重新拉取源码\"重试）："
                            + ex.getMessage());
                }
            }
        } else if (isSvnPullMethod(projectConfigDTO.getDetectionMethod())) {
            // SVN拉取：与 Git 同构（复用 GitConfig 存地址/版本路径/凭证，重拉判定同口径），
            // 区别仅在于拉取实现走 SvnSourceService（SVNKit）
            GitConfig previousGitConfig = null;
            if (projectConfig.getGitConfigId() != null) {
                previousGitConfig = gitConfigRepository.findById(projectConfig.getGitConfigId()).orElse(null);
            }
            GitConfig nextGitConfig = buildSvnConfig(projectConfigDTO);
            boolean pointerChanged = shouldRefreshGitSource(projectConfig, projectConfigDTO, previousGitConfig,
                    nextGitConfig);
            boolean fetchDependencies = resolveFetchDependencies(projectConfig, projectConfigDTO);
            boolean dependenciesScopeFlipped = dependenciesFetchFlipped(projectConfig, projectConfigDTO);
            Long gitConfigId = saveOrUpdateGitConfig(projectConfig, nextGitConfig);
            projectConfig.setGitConfigId(gitConfigId);
            if (pointerChanged) {
                // SVN 指针变化/首次配置/勾选强制刷新：同步拉取，失败阻断保存（换源语义）；
                // 依赖拉取为尽力语义——失败明细落库，进页气泡提示
                SvnSourceService.SvnFetchOutcome outcome = svnSourceService.fetchAndPackage(
                        projectConfigDTO.getProjectId(),
                        projectConfigDTO.getGitUrl(),
                        projectConfigDTO.getGitBranch(),
                        projectConfigDTO.getCredentialId(),
                        fetchDependencies,
                        Boolean.TRUE.equals(projectConfigDTO.getForceGitRefresh())
                );
                projectConfig.setFileUuid(outcome.getPackageFilename());
                projectConfig.setDepFetchFailures(serializeFailures(outcome.getDependencyFetchFailures()));
            } else if (dependenciesScopeFlipped) {
                // 仅依赖口径翻转：优先本地缓存工作副本重打包（不访问 SVN 远程），缓存不可用回退远程
                try {
                    SvnSourceService.SvnFetchOutcome outcome;
                    try {
                        outcome = svnSourceService.repackageFromLocalCache(
                                projectConfigDTO.getProjectId(),
                                projectConfigDTO.getGitUrl(),
                                projectConfigDTO.getGitBranch(),
                                fetchDependencies);
                    } catch (SvnSourceService.LocalCacheUnavailableException cacheEx) {
                        log.info("SVN local source cache unavailable, fallback to remote fetch projectId={}: {}",
                                projectConfigDTO.getProjectId(), cacheEx.getMessage());
                        outcome = svnSourceService.fetchAndPackage(
                                projectConfigDTO.getProjectId(),
                                projectConfigDTO.getGitUrl(),
                                projectConfigDTO.getGitBranch(),
                                projectConfigDTO.getCredentialId(),
                                fetchDependencies,
                                Boolean.TRUE.equals(projectConfigDTO.getForceGitRefresh())
                        );
                    }
                    projectConfig.setFileUuid(outcome.getPackageFilename());
                    projectConfig.setDepFetchFailures(serializeFailures(outcome.getDependencyFetchFailures()));
                } catch (RuntimeException ex) {
                    log.warn("SVN source repackage after dependency toggle failed, keep old package projectId={}: {}",
                            projectConfigDTO.getProjectId(), ex.getMessage());
                    sourceSyncWarnings.add("依赖开关变更后的源码重新打包失败，已保留原源码包（可勾选\"保存时重新拉取源码\"重试）："
                            + ex.getMessage());
                }
            }
        } else {
            projectConfig.setGitConfigId(null);
            // 本地上传：开启开关时解压→拉依赖→重打包（换 uuid 并同步 FileInfo），关闭时还原源包；
            // 加工失败同样不阻断保存，回退为源上传包并回传告警
            String packageToBind = resolvePackageToBind(projectConfig, projectConfigDTO.getFileUuid(),
                    sourceSyncWarnings);
            String targetFileUuid;
            try {
                UploadedDependencyPackageService.ProcessOutcome outcome =
                        uploadedDependencyPackageService.ensureProcessed(
                                projectConfigDTO.getProjectId(),
                                packageToBind,
                                resolveFetchDependencies(projectConfig, projectConfigDTO));
                targetFileUuid = outcome.getPackageFilename();
                projectConfig.setDepFetchFailures(serializeFailures(outcome.getDependencyFetchFailures()));
            } catch (RuntimeException ex) {
                log.warn("Uploaded package dependency processing failed, keep source package projectId={}: {}",
                        projectConfigDTO.getProjectId(), ex.getMessage());
                targetFileUuid = packageToBind;
                sourceSyncWarnings.add("上传包依赖拉取失败，已保留原上传包（可勾选\"保存时重新拉取源码\"重试）："
                        + ex.getMessage());
            }
            projectConfig.setFileUuid(targetFileUuid);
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
        if (projectConfigDTO.getFetchDependencies() != null) {
            projectConfig.setFetchDependencies(
                    Boolean.TRUE.equals(projectConfigDTO.getFetchDependencies()));
        }
        if (projectConfigDTO.getAnalyzeDependencyCode() != null) {
            projectConfig.setAnalyzeDependencyCode(
                    Boolean.TRUE.equals(projectConfigDTO.getAnalyzeDependencyCode()));
        }
        if (projectConfigDTO.getDependencyScanMode() != null) {
            projectConfig.setDependencyScanMode(
                    normalizeDependencyScanMode(projectConfigDTO.getDependencyScanMode()));
        }
        if (projectConfigDTO.getDependencyCustomPatterns() != null) {
            projectConfig.setDependencyCustomPatterns(projectConfigDTO.getDependencyCustomPatterns());
        }
        if (projectConfigDTO.getAiAuditConfidenceThreshold() != null) {
            projectConfig.setAiAuditConfidenceThreshold(normalizeAiAuditThreshold(
                    projectConfigDTO.getAiAuditConfidenceThreshold()));
        }
        if (projectConfigDTO.getAiAuditEnabled() != null) {
            projectConfig.setAiAuditEnabled(Boolean.TRUE.equals(projectConfigDTO.getAiAuditEnabled()));
        }
        if (projectConfigDTO.getAiAuditEntryPatrolEnabled() != null) {
            projectConfig.setAiAuditEntryPatrolEnabled(
                    Boolean.TRUE.equals(projectConfigDTO.getAiAuditEntryPatrolEnabled()));
        }
        if (projectConfigDTO.getAiAuditContractMode() != null) {
            projectConfig.setAiAuditContractMode(com.codeaudit.code_audit_backend.audit.ai.evidence.AuditContractMode.parse(
                    projectConfigDTO.getAiAuditContractMode()).name());
        }
        if (projectConfigDTO.getAiAuditShadowTokenBudget() != null) {
            projectConfig.setAiAuditShadowTokenBudget(com.codeaudit.code_audit_backend.audit.ai.evidence.AuditContractMode.shadowBudget(
                    projectConfigDTO.getAiAuditShadowTokenBudget()));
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
        // AI 审计高级范围过滤（类型/等级并集）：null = 请求未携带（不重置）；
        // 空串/归一化后为空 = 显式清除（该维度不参与过滤）
        if (projectConfigDTO.getAiAuditFilterVulnTypes() != null) {
            projectConfig.setAiAuditFilterVulnTypes(
                    normalizeFilterCsv(projectConfigDTO.getAiAuditFilterVulnTypes(), false));
        }
        if (projectConfigDTO.getAiAuditFilterSeverities() != null) {
            projectConfig.setAiAuditFilterSeverities(
                    normalizeFilterCsv(projectConfigDTO.getAiAuditFilterSeverities(), true));
        }
        if (projectConfigDTO.getAiAuditFilterWebSource() != null) {
            projectConfig.setAiAuditFilterWebSource(
                    normalizeWebSourceFilterMode(projectConfigDTO.getAiAuditFilterWebSource()));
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

    private boolean isSvnPullMethod(String detectionMethod) {
        return "SVN拉取".equals(detectionMethod);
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

    /** SVN 拉取的 VCS 指针：复用 GitConfig 列（repoUrl=SVN根地址，branchName=版本路径，默认 trunk）。 */
    private GitConfig buildSvnConfig(ProjectConfigDTO projectConfigDTO) {
        String svnUrl = projectConfigDTO.getGitUrl();
        if (!StringUtils.hasText(svnUrl)) {
            throw new IllegalArgumentException("SVN拉取方式必须填写SVN仓库地址");
        }
        String svnPath = StringUtils.hasText(projectConfigDTO.getGitBranch())
                ? projectConfigDTO.getGitBranch().trim()
                : "trunk";
        GitConfig gitConfig = new GitConfig();
        gitConfig.setId(projectConfigDTO.getGitConfigId());
        gitConfig.setRepoUrl(svnUrl.trim());
        gitConfig.setBranchName(svnPath);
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

    /**
     * 本次保存要绑定的制品。页面或脚本拿着一份过期的配置回写时，请求里带的是更早的制品——
     * 以前会悄悄把项目绑回去。制品登记表 file_info 每个项目只有一行、换制品时复用，始终指向该项目
     * 最近一次上传（或加工出）的制品：项目当前绑定的就是最近上传的那个、请求带来的却是别的制品，
     * 即视为过期，保留当前绑定并回传告警。判不了的（没有登记、当前绑定的不是最近上传的、
     * 请求为空、与当前绑定相同）照旧按请求处理。
     */
    private String resolvePackageToBind(ProjectConfig projectConfig, String requested, List<String> warnings) {
        String bound = projectConfig.getFileUuid();
        if (fileInfoService == null || !StringUtils.hasText(requested) || !StringUtils.hasText(bound)
                || sameArtifact(requested, bound)) {
            return requested;
        }
        String latest;
        try {
            java.util.Optional<FileInfo> info = fileInfoService.getFileInfoByProjectId(projectConfig.getProjectId());
            latest = info.isPresent() ? info.get().getFileUuid() : null;
        } catch (RuntimeException ex) {
            // 判定只是附加保护：登记表查不了不耽误保存
            log.warn("制品新旧判定失败，按请求处理 projectId={}：{}", projectConfig.getProjectId(), ex.getMessage());
            return requested;
        }
        if (!StringUtils.hasText(latest) || !sameArtifact(latest, bound)) {
            return requested;
        }
        String requestedName = requested.trim();
        String boundName = bound.trim();
        log.warn("配置保存携带的制品不是项目最近上传的，保留当前绑定 projectId={} requested={} bound={}",
                projectConfig.getProjectId(), requestedName, boundName);
        warnings.add("请求携带的制品 " + requestedName + " 不是本项目最近上传的 " + boundName
                + "（配置可能已过期），已保留当前制品");
        return bound;
    }

    /** 是不是同一个制品：登记表里的 uuid 不带扩展名，配置里有时带，比去掉扩展名后的名字。 */
    private static boolean sameArtifact(String left, String right) {
        return artifactBase(left).equals(artifactBase(right));
    }

    private static String artifactBase(String name) {
        String trimmed = name.trim();
        int dot = trimmed.lastIndexOf('.');
        return dot > 0 ? trimmed.substring(0, dot) : trimmed;
    }

    /** Git 源码是否需要同步拉取：仅看 Git 指针（地址/分支/凭证）、首次配置、强制刷新与源码包缺失。 */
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

    /**
     * 依赖拉取开关是否翻转（包内容口径变化：依赖目录有无）。
     * 该情形不视为"换源"，重打包失败不应阻断配置保存——否则开关翻转落不了库，
     * 每次保存都会重试拉取。调用时机须在实体 fetchDependencies 被本次请求覆盖之前。
     */
    private boolean dependenciesFetchFlipped(ProjectConfig projectConfig, ProjectConfigDTO projectConfigDTO) {
        return projectConfigDTO.getFetchDependencies() != null
                && Boolean.TRUE.equals(projectConfigDTO.getFetchDependencies())
                        != Boolean.TRUE.equals(projectConfig.getFetchDependencies());
    }

    /** 依赖拉取开关取值：请求未携带时沿用实体当前值（该字段赋值在 git 分支之后，此处仍为旧值）。 */
    private boolean resolveFetchDependencies(ProjectConfig projectConfig, ProjectConfigDTO projectConfigDTO) {
        if (projectConfigDTO.getFetchDependencies() != null) {
            return Boolean.TRUE.equals(projectConfigDTO.getFetchDependencies());
        }
        return Boolean.TRUE.equals(projectConfig.getFetchDependencies());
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

    /** 依赖代码扫描模式归一化：仅 ALL / CUSTOM，其余回退 ALL。 */
    public static String normalizeDependencyScanMode(String value) {
        if ("CUSTOM".equalsIgnoreCase(value)) {
            return "CUSTOM";
        }
        return "ALL";
    }

    private static final Set<String> AI_AUDIT_FILTER_SEVERITIES =
            new LinkedHashSet<>(Arrays.asList("CRITICAL", "HIGH", "MEDIUM", "LOW"));

    /**
     * AI 审计高级范围过滤 CSV 归一化：trim、统一大写、去重、保序；severityCodes 时仅保留
     * 合法等级（CRITICAL/HIGH/MEDIUM/LOW）。等级/类型在闸门匹配侧均忽略大小写，
     * 存储统一大写便于去重。归一化后为空返回 null（= 该维度不参与过滤）。
     */
    public static String normalizeFilterCsv(String value, boolean severityCodes) {
        if (value == null || value.trim().isEmpty()) {
            return null;
        }
        Set<String> normalized = new LinkedHashSet<>();
        for (String item : value.split(",")) {
            String code = item.trim();
            if (code.isEmpty()) {
                continue;
            }
            code = code.toUpperCase(java.util.Locale.ROOT);
            if (severityCodes && !AI_AUDIT_FILTER_SEVERITIES.contains(code)) {
                continue;
            }
            normalized.add(code);
        }
        return normalized.isEmpty() ? null : String.join(",", normalized);
    }

    /** Web 输入源过滤模式归一化：仅 ONLY_WEB / EXCLUDE_WEB，其余（含空）返回 null（= 不过滤）。 */
    public static String normalizeWebSourceFilterMode(String value) {
        if ("ONLY_WEB".equals(value) || "EXCLUDE_WEB".equals(value)) {
            return value;
        }
        return null;
    }

    /** 尽力拉取失败明细序列化落库：空清单写 null（气泡不出现）。 */
    private static String serializeFailures(
            java.util.List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> failures) {
        if (failures == null || failures.isEmpty()) {
            return null;
        }
        return com.alibaba.fastjson2.JSON.toJSONString(failures);
    }
}
