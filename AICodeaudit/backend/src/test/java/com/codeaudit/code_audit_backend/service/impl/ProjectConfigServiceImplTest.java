package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.model.GitConfig;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.GitConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.GitSourceService;
import com.codeaudit.code_audit_backend.service.UploadStorageCleanupService;
import com.codeaudit.code_audit_backend.service.UploadedDependencyPackageService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ProjectConfigServiceImplTest {

    @Mock
    private ProjectConfigRepository projectConfigRepository;
    @Mock
    private GitConfigRepository gitConfigRepository;
    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private GitSourceService gitSourceService;
    @Mock
    private com.codeaudit.code_audit_backend.service.SvnSourceService svnSourceService;
    @Mock
    private UploadedDependencyPackageService uploadedDependencyPackageService;
    @Mock
    private UploadStorageCleanupService uploadStorageCleanupService;
    @Mock
    private FindingMergeService findingMergeService;
    @Mock
    private ObjectProvider<FindingMergeService> findingMergeServiceProvider;

    private ProjectConfigServiceImpl service;

    @BeforeEach
    void setUp() {
        service = new ProjectConfigServiceImpl(
                projectConfigRepository,
                gitConfigRepository,
                projectRepository,
                gitSourceService,
                svnSourceService,
                uploadedDependencyPackageService,
                uploadStorageCleanupService,
                findingMergeServiceProvider);
    }

    @Test
    void savesAndReturnsProjectAiAuditScope() {
        Long projectId = 42L;
        Project project = new Project();
        project.setId(projectId);
        when(projectConfigRepository.findByProjectId(projectId)).thenReturn(null);
        when(projectConfigRepository.save(any(ProjectConfig.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(projectRepository.save(any(Project.class))).thenAnswer(invocation -> invocation.getArgument(0));

        ProjectConfigDTO request = baseConfig(projectId);
        request.setAiAuditConfidenceThreshold(0.8D);
        request.setAiAuditModel("  deepseek-chat  ");
        request.setAiRagModel("qwen-max");
        request.setAiEmbeddingModel("text-embedding-3-large");
        request.setSecurityAgentEnabled(true);
        request.setSecurityAgentAutoRun(true);
        request.setSecurityAgentModules("AUTHZ,CONFIG");
        request.setSecurityAgentRunMode("STATIC_AI");
        request.setSecurityAgentConfidenceThreshold(0.8D);
        request.setSecurityAgentSyncToVulnOps(true);
        request.setForceGitRefresh(false);

        ProjectConfigDTO result = service.createOrUpdateProjectConfig(request);

        ArgumentCaptor<ProjectConfig> captor = ArgumentCaptor.forClass(ProjectConfig.class);
        verify(projectConfigRepository).save(captor.capture());
        org.junit.jupiter.api.Assertions.assertEquals(
                Double.valueOf(0.8D), captor.getValue().getAiAuditConfidenceThreshold());
        org.junit.jupiter.api.Assertions.assertEquals(
                Double.valueOf(0.8D), result.getAiAuditConfidenceThreshold());
        // 项目级模型覆盖：trim 后保存，roundtrip 不丢
        org.junit.jupiter.api.Assertions.assertEquals("deepseek-chat", captor.getValue().getAiAuditModel());
        org.junit.jupiter.api.Assertions.assertEquals("deepseek-chat", result.getAiAuditModel());
        org.junit.jupiter.api.Assertions.assertEquals("qwen-max", result.getAiRagModel());
        org.junit.jupiter.api.Assertions.assertEquals("text-embedding-3-large", result.getAiEmbeddingModel());
        assertTrue(Boolean.TRUE.equals(captor.getValue().getSecurityAgentEnabled()));
        assertTrue(Boolean.TRUE.equals(result.getSecurityAgentEnabled()));
        assertTrue(Boolean.FALSE.equals(captor.getValue().getForceGitRefresh()));
        assertTrue(Boolean.FALSE.equals(result.getForceGitRefresh()));
        assertTrue(Boolean.TRUE.equals(captor.getValue().getSdkSourceSearchEnabled()));
        assertTrue(Boolean.TRUE.equals(result.getSdkSourceSearchEnabled()));
        org.junit.jupiter.api.Assertions.assertEquals(
                "AUTHZ,CONFIG", result.getSecurityAgentModules());
        org.junit.jupiter.api.Assertions.assertEquals(
                "STATIC_AI", result.getSecurityAgentRunMode());
        // 新建配置没有老引擎，不触发台账处置
        verifyNoInteractions(findingMergeService);
    }

    @Test
    void engineSwitchRetiresPreviousEngineLedgerFindings() {
        Long projectId = 44L;
        Project project = new Project();
        project.setId(projectId);
        ProjectConfig existing = new ProjectConfig();
        existing.setId(10L);
        existing.setProjectId(projectId);
        existing.setEngine("INTERNAL");

        when(projectConfigRepository.findByProjectId(projectId)).thenReturn(existing);
        when(projectConfigRepository.save(existing)).thenReturn(existing);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(projectRepository.save(any(Project.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(findingMergeServiceProvider.getObject()).thenReturn(findingMergeService);

        ProjectConfigDTO request = baseConfig(projectId);
        request.setEngine("JAVA_DEEP");
        service.createOrUpdateProjectConfig(request);

        verify(findingMergeService).retireEngineFindings(projectId, "INTERNAL", "JAVA_DEEP", "engine_switch");
    }

    @Test
    void sameEngineSaveDoesNotRetireLedgerFindings() {
        Long projectId = 45L;
        Project project = new Project();
        project.setId(projectId);
        ProjectConfig existing = new ProjectConfig();
        existing.setId(11L);
        existing.setProjectId(projectId);
        existing.setEngine("内置引擎");

        when(projectConfigRepository.findByProjectId(projectId)).thenReturn(existing);
        when(projectConfigRepository.save(existing)).thenReturn(existing);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(projectRepository.save(any(Project.class))).thenAnswer(invocation -> invocation.getArgument(0));

        service.createOrUpdateProjectConfig(baseConfig(projectId));

        verifyNoInteractions(findingMergeService);
    }

    @Test
    void omittedBooleanSettingsDoNotResetExistingProjectConfiguration() {
        Long projectId = 43L;
        Project project = new Project();
        project.setId(projectId);
        ProjectConfig existing = new ProjectConfig();
        existing.setId(9L);
        existing.setProjectId(projectId);
        existing.setScanDependencies(true);
        existing.setScanComponentVulnerabilities(true);
        existing.setAiAuditConfidenceThreshold(0.6D);
        existing.setAiAuditModel("deepseek-chat");
        existing.setAiRagModel("qwen-max");
        existing.setAiEmbeddingModel("text-embedding-3-large");
        existing.setSecurityAgentEnabled(true);
        existing.setSecurityAgentAutoRun(true);
        existing.setSecurityAgentModules("AUTHZ,CONFIG");
        existing.setSecurityAgentRunMode("STATIC_AI");
        existing.setSecurityAgentConfidenceThreshold(0.85D);
        existing.setSecurityAgentSyncToVulnOps(true);
        existing.setForceGitRefresh(false);

        when(projectConfigRepository.findByProjectId(projectId)).thenReturn(existing);
        when(projectConfigRepository.save(existing)).thenReturn(existing);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(projectRepository.save(any(Project.class))).thenAnswer(invocation -> invocation.getArgument(0));

        ProjectConfigDTO request = baseConfig(projectId);
        ProjectConfigDTO result = service.createOrUpdateProjectConfig(request);

        assertTrue(Boolean.TRUE.equals(existing.getScanDependencies()));
        assertTrue(Boolean.TRUE.equals(existing.getScanComponentVulnerabilities()));
        // 请求未携带阈值（null）时不重置已有配置
        org.junit.jupiter.api.Assertions.assertEquals(
                Double.valueOf(0.6D), existing.getAiAuditConfidenceThreshold());
        org.junit.jupiter.api.Assertions.assertEquals(
                Double.valueOf(0.6D), result.getAiAuditConfidenceThreshold());
        // 请求未携带模型覆盖字段（null）时不重置已有配置
        org.junit.jupiter.api.Assertions.assertEquals("deepseek-chat", existing.getAiAuditModel());
        org.junit.jupiter.api.Assertions.assertEquals("qwen-max", existing.getAiRagModel());
        org.junit.jupiter.api.Assertions.assertEquals("text-embedding-3-large", existing.getAiEmbeddingModel());
        org.junit.jupiter.api.Assertions.assertEquals("deepseek-chat", result.getAiAuditModel());
        assertTrue(Boolean.TRUE.equals(existing.getSecurityAgentEnabled()));
        assertTrue(Boolean.FALSE.equals(existing.getForceGitRefresh()));
        assertTrue(Boolean.FALSE.equals(result.getForceGitRefresh()));
        org.junit.jupiter.api.Assertions.assertEquals(
                "AUTHZ,CONFIG", result.getSecurityAgentModules());
        org.junit.jupiter.api.Assertions.assertEquals(
                Double.valueOf(0.85D), result.getSecurityAgentConfidenceThreshold());
    }

    @Test
    void aiAuditThresholdNormalizesNullAndClampsOutOfRange() {
        // null → 0.5（Web 入口基准可信度）；越界 clamp 到 [0,1]
        org.junit.jupiter.api.Assertions.assertEquals(0.5D, ProjectConfigServiceImpl.normalizeAiAuditThreshold(null), 1e-9);
        org.junit.jupiter.api.Assertions.assertEquals(0.5D, ProjectConfigServiceImpl.normalizeAiAuditThreshold(0.5D), 1e-9);
        org.junit.jupiter.api.Assertions.assertEquals(0D, ProjectConfigServiceImpl.normalizeAiAuditThreshold(-1D), 1e-9);
        org.junit.jupiter.api.Assertions.assertEquals(1D, ProjectConfigServiceImpl.normalizeAiAuditThreshold(2D), 1e-9);
    }

    @Test
    void modelOverrideNormalizesBlankAndClearsExplicitly() {
        // 归一化：空白 → null（跟随系统绑定）
        org.junit.jupiter.api.Assertions.assertNull(ProjectConfigServiceImpl.normalizeModelOverride(null));
        org.junit.jupiter.api.Assertions.assertNull(ProjectConfigServiceImpl.normalizeModelOverride("   "));
        org.junit.jupiter.api.Assertions.assertEquals("m1", ProjectConfigServiceImpl.normalizeModelOverride(" m1 "));

        // 显式传空串 = 清除覆盖（回到跟随系统），与「未携带字段不重置」区分
        Long projectId = 46L;
        Project project = new Project();
        project.setId(projectId);
        ProjectConfig existing = new ProjectConfig();
        existing.setId(12L);
        existing.setProjectId(projectId);
        existing.setAiAuditModel("deepseek-chat");
        existing.setAiRagModel("qwen-max");
        existing.setAiEmbeddingModel("text-embedding-3-large");

        when(projectConfigRepository.findByProjectId(projectId)).thenReturn(existing);
        when(projectConfigRepository.save(existing)).thenReturn(existing);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(projectRepository.save(any(Project.class))).thenAnswer(invocation -> invocation.getArgument(0));

        ProjectConfigDTO request = baseConfig(projectId);
        request.setAiAuditModel("");
        request.setAiRagModel("   ");
        request.setAiEmbeddingModel("");
        ProjectConfigDTO result = service.createOrUpdateProjectConfig(request);

        org.junit.jupiter.api.Assertions.assertNull(existing.getAiAuditModel());
        org.junit.jupiter.api.Assertions.assertNull(existing.getAiRagModel());
        org.junit.jupiter.api.Assertions.assertNull(existing.getAiEmbeddingModel());
        org.junit.jupiter.api.Assertions.assertNull(result.getAiAuditModel());
        org.junit.jupiter.api.Assertions.assertNull(result.getAiRagModel());
        org.junit.jupiter.api.Assertions.assertNull(result.getAiEmbeddingModel());
    }

    @Test
    void aiAuditScopeFilterNormalizesPersistsAndClearsExplicitly() {
        // 归一化：统一大写、trim、去重；等级非法值剔除；Web 模式非法回退 null（不过滤）
        org.junit.jupiter.api.Assertions.assertEquals("SQL_INJECTION,XSS",
                ProjectConfigServiceImpl.normalizeFilterCsv(" SQL_INJECTION ,xss,, XSS ", false));
        org.junit.jupiter.api.Assertions.assertEquals("HIGH,LOW",
                ProjectConfigServiceImpl.normalizeFilterCsv(" high , low , BOGUS ,,HIGH ", true));
        org.junit.jupiter.api.Assertions.assertNull(ProjectConfigServiceImpl.normalizeFilterCsv("  ,, ", false));
        org.junit.jupiter.api.Assertions.assertEquals("ONLY_WEB",
                ProjectConfigServiceImpl.normalizeWebSourceFilterMode("ONLY_WEB"));
        org.junit.jupiter.api.Assertions.assertEquals("EXCLUDE_WEB",
                ProjectConfigServiceImpl.normalizeWebSourceFilterMode("EXCLUDE_WEB"));
        org.junit.jupiter.api.Assertions.assertNull(ProjectConfigServiceImpl.normalizeWebSourceFilterMode("EVERYTHING"));

        // 未携带（null）不重置已有过滤配置
        Long projectId = 50L;
        Project project = new Project();
        project.setId(projectId);
        ProjectConfig existing = new ProjectConfig();
        existing.setId(13L);
        existing.setProjectId(projectId);
        existing.setAiAuditFilterVulnTypes("SQL_INJECTION");
        existing.setAiAuditFilterSeverities("HIGH");
        existing.setAiAuditFilterWebSource("ONLY_WEB");

        when(projectConfigRepository.findByProjectId(projectId)).thenReturn(existing);
        when(projectConfigRepository.save(existing)).thenReturn(existing);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(projectRepository.save(any(Project.class))).thenAnswer(invocation -> invocation.getArgument(0));

        ProjectConfigDTO request = baseConfig(projectId);
        ProjectConfigDTO result = service.createOrUpdateProjectConfig(request);
        org.junit.jupiter.api.Assertions.assertEquals("SQL_INJECTION", existing.getAiAuditFilterVulnTypes());
        org.junit.jupiter.api.Assertions.assertEquals("HIGH", existing.getAiAuditFilterSeverities());
        org.junit.jupiter.api.Assertions.assertEquals("ONLY_WEB", existing.getAiAuditFilterWebSource());
        org.junit.jupiter.api.Assertions.assertEquals("SQL_INJECTION", result.getAiAuditFilterVulnTypes());
        org.junit.jupiter.api.Assertions.assertEquals("ONLY_WEB", result.getAiAuditFilterWebSource());

        // 空串/空白/非法值 = 显式清除（该维度回到不参与过滤）
        request.setAiAuditFilterVulnTypes("");
        request.setAiAuditFilterSeverities("  ");
        request.setAiAuditFilterWebSource("BOGUS");
        ProjectConfigDTO cleared = service.createOrUpdateProjectConfig(request);
        org.junit.jupiter.api.Assertions.assertNull(existing.getAiAuditFilterVulnTypes());
        org.junit.jupiter.api.Assertions.assertNull(existing.getAiAuditFilterSeverities());
        org.junit.jupiter.api.Assertions.assertNull(existing.getAiAuditFilterWebSource());
        org.junit.jupiter.api.Assertions.assertNull(cleared.getAiAuditFilterVulnTypes());
        org.junit.jupiter.api.Assertions.assertNull(cleared.getAiAuditFilterWebSource());
    }

    @Test
    void dependencyToggleFlipRepackageFailureKeepsOldPackageAndWarns() {
        // 地址/分支/凭证未变，仅依赖开关翻转：重打包失败不能阻断保存，
        // 否则开关落不了库，每次保存都会重试拉取（用户契约：无分支变化不重复拉源码）
        Long projectId = 47L;
        Project project = new Project();
        project.setId(projectId);
        ProjectConfig existing = gitPullConfig(projectId);
        when(projectConfigRepository.findByProjectId(projectId)).thenReturn(existing);
        when(projectConfigRepository.save(existing)).thenReturn(existing);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(projectRepository.save(any(Project.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(gitSourceService.repackageFromLocalCache(any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean()))
                .thenThrow(new GitSourceService.LocalCacheUnavailableException("本地源码缓存元数据缺失"));
        when(gitSourceService.fetchAndPackage(any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean(), org.mockito.ArgumentMatchers.anyBoolean()))
                .thenThrow(new IllegalStateException("无法执行命令（mvn）：请确认运行环境已安装对应工具链"));

        ProjectConfigDTO request = gitPullRequest(projectId);
        request.setFetchDependencies(true);
        ProjectConfigDTO result = service.createOrUpdateProjectConfig(request);

        // 保存成功 + 开关已持久化 + 旧源码包保留 + 告警回传
        assertTrue(Boolean.TRUE.equals(existing.getFetchDependencies()));
        org.junit.jupiter.api.Assertions.assertEquals("old-package.zip", existing.getFileUuid());
        org.junit.jupiter.api.Assertions.assertEquals("old-package.zip", result.getFileUuid());
        assertTrue(result.getSourceSyncWarning() != null && result.getSourceSyncWarning().contains("mvn"));
    }

    @Test
    void dependencyToggleFlipRepackagesFromLocalCacheWithoutRemoteFetch() {
        // 仅依赖开关翻转（Git 指针未变）：优先本地缓存重打包，不得触发远程 git fetch
        Long projectId = 50L;
        Project project = new Project();
        project.setId(projectId);
        ProjectConfig existing = gitPullConfig(projectId);
        when(projectConfigRepository.findByProjectId(projectId)).thenReturn(existing);
        when(projectConfigRepository.save(existing)).thenReturn(existing);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(projectRepository.save(any(Project.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(gitSourceService.repackageFromLocalCache(projectId, "https://example.com/repo.git", "master", true))
                .thenReturn(new GitSourceService.GitFetchOutcome("local-cache-package.zip", null));

        ProjectConfigDTO request = gitPullRequest(projectId);
        request.setFetchDependencies(true);
        ProjectConfigDTO result = service.createOrUpdateProjectConfig(request);

        org.junit.jupiter.api.Assertions.assertEquals("local-cache-package.zip", existing.getFileUuid());
        org.junit.jupiter.api.Assertions.assertEquals("local-cache-package.zip", result.getFileUuid());
        org.junit.jupiter.api.Assertions.assertNull(result.getSourceSyncWarning());
        verify(gitSourceService).repackageFromLocalCache(projectId, "https://example.com/repo.git", "master", true);
        verify(gitSourceService, org.mockito.Mockito.never()).fetchAndPackage(any(), any(), any(), any(),
                org.mockito.ArgumentMatchers.anyBoolean(), org.mockito.ArgumentMatchers.anyBoolean());
    }

    @Test
    void dependencyToggleFlipFallsBackToRemoteWhenLocalCacheUnavailable() {
        // 本地缓存缺失（换机器/缓存被清理）：回退远程拉取，换源语义不变
        Long projectId = 51L;
        Project project = new Project();
        project.setId(projectId);
        ProjectConfig existing = gitPullConfig(projectId);
        when(projectConfigRepository.findByProjectId(projectId)).thenReturn(existing);
        when(projectConfigRepository.save(existing)).thenReturn(existing);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(projectRepository.save(any(Project.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(gitSourceService.repackageFromLocalCache(projectId, "https://example.com/repo.git", "master", true))
                .thenThrow(new GitSourceService.LocalCacheUnavailableException("本地源码缓存元数据缺失"));
        when(gitSourceService.fetchAndPackage(projectId, "https://example.com/repo.git", "master", null, true, false))
                .thenReturn(new GitSourceService.GitFetchOutcome("remote-package.zip", null));

        ProjectConfigDTO request = gitPullRequest(projectId);
        request.setFetchDependencies(true);
        ProjectConfigDTO result = service.createOrUpdateProjectConfig(request);

        org.junit.jupiter.api.Assertions.assertEquals("remote-package.zip", existing.getFileUuid());
        org.junit.jupiter.api.Assertions.assertEquals("remote-package.zip", result.getFileUuid());
        verify(gitSourceService).fetchAndPackage(projectId, "https://example.com/repo.git", "master", null, true, false);
    }

    @Test
    void saveAfterTogglePersistedDoesNotRefetchGitSource() {
        // 开关已落库后再次保存（口径一致）：不得再触发拉取
        Long projectId = 48L;
        Project project = new Project();
        project.setId(projectId);
        ProjectConfig existing = gitPullConfig(projectId);
        existing.setFetchDependencies(true);
        when(projectConfigRepository.findByProjectId(projectId)).thenReturn(existing);
        when(projectConfigRepository.save(existing)).thenReturn(existing);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(projectRepository.save(any(Project.class))).thenAnswer(invocation -> invocation.getArgument(0));

        ProjectConfigDTO request = gitPullRequest(projectId);
        request.setFetchDependencies(true);
        ProjectConfigDTO result = service.createOrUpdateProjectConfig(request);

        verifyNoInteractions(gitSourceService);
        org.junit.jupiter.api.Assertions.assertNull(result.getSourceSyncWarning());
        org.junit.jupiter.api.Assertions.assertEquals("old-package.zip", result.getFileUuid());
    }

    @Test
    void gitBranchChangeStillFailsSaveWhenFetchFails() {
        // Git 指针真变化时保持硬失败语义：换源失败必须阻断保存
        Long projectId = 49L;
        ProjectConfig existing = gitPullConfig(projectId);
        when(projectConfigRepository.findByProjectId(projectId)).thenReturn(existing);
        when(gitConfigRepository.save(any(GitConfig.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        when(gitSourceService.fetchAndPackage(any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean(), org.mockito.ArgumentMatchers.anyBoolean()))
                .thenThrow(new IllegalStateException("Git拉取并打包失败: 分支不存在"));

        ProjectConfigDTO request = gitPullRequest(projectId);
        request.setGitBranch("dev");
        org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class,
                () -> service.createOrUpdateProjectConfig(request));
    }

    private ProjectConfig gitPullConfig(Long projectId) {
        ProjectConfig existing = new ProjectConfig();
        existing.setId(20L);
        existing.setProjectId(projectId);
        existing.setEngine("内置引擎");
        existing.setDetectionMethod("Git拉取");
        existing.setGitConfigId(36L);
        existing.setFileUuid("old-package.zip");
        existing.setForceGitRefresh(false);
        existing.setFetchDependencies(false);

        GitConfig gitConfig = new GitConfig();
        gitConfig.setId(36L);
        gitConfig.setRepoUrl("https://example.com/repo.git");
        gitConfig.setBranchName("master");
        gitConfig.setCredentialId(null);
        when(gitConfigRepository.findById(36L)).thenReturn(Optional.of(gitConfig));
        return existing;
    }

    private ProjectConfigDTO gitPullRequest(Long projectId) {
        ProjectConfigDTO config = baseConfig(projectId);
        config.setDetectionMethod("Git拉取");
        config.setGitConfigId(36L);
        config.setGitUrl("https://example.com/repo.git");
        config.setGitBranch("master");
        config.setCredentialId(null);
        config.setForceGitRefresh(false);
        config.setFetchDependencies(false);
        return config;
    }

    private ProjectConfigDTO baseConfig(Long projectId) {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setProjectId(projectId);
        config.setProjectName("demo");
        config.setSystemId(7L);
        config.setVersion("v1");
        config.setLanguage("java源码");
        config.setEngine("内置引擎");
        config.setSecurityLevel(1);
        config.setSendEmail("否");
        config.setDetectionMethod("本地上传");
        config.setDefaultScanMode("incremental");
        return config;
    }
}
