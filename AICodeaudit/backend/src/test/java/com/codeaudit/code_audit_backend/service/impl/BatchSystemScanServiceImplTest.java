package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.BatchSystemScanPrecheckItem;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanPrecheckRequest;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanRequest;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.ProjectDTO;
import com.codeaudit.code_audit_backend.dto.ScanConfigTemplateDTO;
import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.BatchSystemScanJobRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.scan.MemoryPressureGuard;
import com.codeaudit.code_audit_backend.scan.ScanPipelineService;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.lang.reflect.Method;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class BatchSystemScanServiceImplTest {

    @Mock
    private SystemRepository systemRepository;
    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private ProjectServiceImpl projectService;
    @Mock
    private ProjectConfigServiceImpl projectConfigService;
    @Mock
    private ScanPipelineService scanPipelineService;
    @Mock
    private com.codeaudit.code_audit_backend.audit.AuditTaskProcessor auditTaskProcessor;
    @Mock
    private ScanConfigTemplateServiceImpl templateService;
    @Mock
    private BatchSystemScanJobRepository jobRepository;
    @Mock
    private MemoryPressureGuard memoryPressureGuard;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private ProjectComponentRepository projectComponentRepository;

    private BatchSystemScanServiceImpl service;

    @BeforeEach
    void setUp() {
        service = new BatchSystemScanServiceImpl(
                systemRepository,
                projectRepository,
                projectService,
                projectConfigService,
                scanPipelineService,
                auditTaskProcessor,
                templateService,
                jobRepository,
                memoryPressureGuard,
                vulnerabilityRepository,
                componentVulnerabilityRepository,
                projectComponentRepository);
    }

    @Test
    void incrementalTemplateDoesNotForceOverwrite() {
        BatchSystemScanRequest request = new BatchSystemScanRequest();
        ScanConfigTemplateDTO template = template(ScanOptions.MODE_INCREMENTAL);

        assertFalse(invokeResolveOverwrite(request, template));
    }

    @Test
    void fullTemplateForcesOverwrite() {
        BatchSystemScanRequest request = new BatchSystemScanRequest();
        ScanConfigTemplateDTO template = template(ScanOptions.MODE_FULL);

        assertTrue(invokeResolveOverwrite(request, template));
    }

    @Test
    void explicitOverwriteTakesPrecedenceOverTemplateMode() {
        BatchSystemScanRequest request = new BatchSystemScanRequest();
        request.setOverwrite(false);

        assertFalse(invokeResolveOverwrite(request, template(ScanOptions.MODE_FULL)));
    }

    @Test
    void requestTemplateIdTakesPrecedenceOverStaleTemplateObjectId() {
        BatchSystemScanRequest request = new BatchSystemScanRequest();
        request.setTemplateId(9L);
        ScanConfigTemplateDTO supplied = template(ScanOptions.MODE_INCREMENTAL);
        supplied.setId(3L);
        request.setTemplate(supplied);

        ScanConfigTemplateDTO resolved = invokeResolveTemplate(request);

        assertEquals(Long.valueOf(9L), resolved.getId());
    }

    @Test
    void forceGitRefreshDefaultsToEnabledAndSupportsExplicitDisable() {
        BatchSystemScanRequest request = new BatchSystemScanRequest();
        ScanConfigTemplateDTO template = template(ScanOptions.MODE_INCREMENTAL);
        template.setForceGitRefresh(null);

        assertTrue(invokeResolveForceGitRefresh(request, template));

        request.setForceGitRefresh(false);
        assertFalse(invokeResolveForceGitRefresh(request, template));
    }

    @Test
    void projectConfigurationCarriesTemplateAndRequestSettings() {
        System system = new System();
        system.setId(8L);
        system.setRepositoryUrl("https://git.example.com/security/demo.git");

        ProjectDTO project = new ProjectDTO();
        project.setId(18L);
        project.setName("demo");
        project.setVersion("batch-git");

        ScanConfigTemplateDTO template = template(ScanOptions.MODE_INCREMENTAL);
        template.setSdkSourceSearchEnabled(true);
        template.setScanDependencies(true);
        template.setForceGitRefresh(false);

        BatchSystemScanRequest request = new BatchSystemScanRequest();
        request.setForceGitRefresh(true);

        ProjectConfigDTO config = invokeBuildProjectConfig(system, project, template, request);

        assertEquals("Git拉取", config.getDetectionMethod());
        assertEquals("https://git.example.com/security/demo.git", config.getGitUrl());
        assertTrue(Boolean.TRUE.equals(config.getForceGitRefresh()));
        assertTrue(Boolean.TRUE.equals(config.getSdkSourceSearchEnabled()));
        assertTrue(Boolean.TRUE.equals(config.getScanDependencies()));
    }

    @Test
    void manualProjectWithSameVersionGetsJobScopedBatchVersion() {
        System system = new System();
        system.setId(8L);
        system.setSystemName("demo");

        Project manualProject = new Project();
        manualProject.setId(31L);
        manualProject.setDescription("人工创建");
        manualProject.setDetectionMethod("本地上传");

        when(projectRepository.findBySystemIdAndVersion(8L, "release-1"))
                .thenReturn(manualProject);
        when(projectRepository.findBySystemIdAndVersion(8L, "release-1-batch-88"))
                .thenReturn(null);
        when(projectService.createProject(any(ProjectDTO.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        BatchSystemScanRequest request = new BatchSystemScanRequest();
        request.setProjectVersion("release-1");

        ProjectDTO project = invokeCreateOrReuseProject(system, template(ScanOptions.MODE_INCREMENTAL), request, 88L);

        ArgumentCaptor<ProjectDTO> captor = ArgumentCaptor.forClass(ProjectDTO.class);
        verify(projectService).createProject(captor.capture());
        assertEquals("release-1-batch-88", captor.getValue().getVersion());
        assertEquals("批量扫描自动创建", captor.getValue().getDescription());
        assertEquals("release-1-batch-88", project.getVersion());
    }

    @Test
    void precheckFlagsReusableBatchProjectWithExistingResults() {
        System system = new System();
        system.setId(8L);
        system.setSystemName("demo");
        system.setRepositoryUrl("https://git.example.com/security/demo.git");

        Project batchProject = new Project();
        batchProject.setId(18L);
        batchProject.setVersion("batch-git");
        batchProject.setDescription("批量扫描自动创建");
        batchProject.setDetectionMethod("Git拉取");

        when(systemRepository.findById(8L)).thenReturn(java.util.Optional.of(system));
        when(projectRepository.findBySystemIdAndVersion(8L, "batch-git")).thenReturn(batchProject);
        when(vulnerabilityRepository.countByProject_Id(18L)).thenReturn(3L);
        when(vulnerabilityRepository.countByProject_IdAndAiAuditConclusionIsNotNull(18L)).thenReturn(2L);
        when(componentVulnerabilityRepository.countByProject_Id(18L)).thenReturn(1L);
        when(projectComponentRepository.countByProject_Id(18L)).thenReturn(4L);

        BatchSystemScanPrecheckRequest request = new BatchSystemScanPrecheckRequest();
        request.setSystemIds(java.util.Collections.singletonList(8L));

        java.util.List<BatchSystemScanPrecheckItem> items = service.precheckResetImpact(request);

        assertEquals(1, items.size());
        BatchSystemScanPrecheckItem item = items.get(0);
        assertTrue(item.isReusableProject());
        assertTrue(item.isHasScanResults());
        assertEquals(Long.valueOf(18L), item.getProjectId());
        assertEquals(3L, item.getVulnerabilityCount());
        assertEquals(2L, item.getAiAuditConclusionCount());
        assertEquals(5L, item.getComponentSnapshotCount());
    }

    @Test
    void precheckDoesNotFlagManualProjectOrMissingProject() {
        System manualSlotSystem = new System();
        manualSlotSystem.setId(8L);
        manualSlotSystem.setSystemName("demo");
        manualSlotSystem.setRepositoryUrl("https://git.example.com/security/demo.git");
        Project manualProject = new Project();
        manualProject.setId(31L);
        manualProject.setDescription("人工创建");
        manualProject.setDetectionMethod("本地上传");

        System freshSystem = new System();
        freshSystem.setId(9L);
        freshSystem.setSystemName("fresh");
        freshSystem.setRepositoryUrl("https://git.example.com/security/fresh.git");

        when(systemRepository.findById(8L)).thenReturn(java.util.Optional.of(manualSlotSystem));
        when(systemRepository.findById(9L)).thenReturn(java.util.Optional.of(freshSystem));
        when(projectRepository.findBySystemIdAndVersion(8L, "batch-git")).thenReturn(manualProject);
        when(projectRepository.findBySystemIdAndVersion(9L, "batch-git")).thenReturn(null);

        BatchSystemScanPrecheckRequest request = new BatchSystemScanPrecheckRequest();
        request.setSystemIds(java.util.Arrays.asList(8L, 9L));

        java.util.List<BatchSystemScanPrecheckItem> items = service.precheckResetImpact(request);

        assertEquals(2, items.size());
        for (BatchSystemScanPrecheckItem item : items) {
            assertFalse(item.isReusableProject());
            assertFalse(item.isHasScanResults());
            assertNull(item.getProjectId());
        }
    }

    private ScanConfigTemplateDTO template(String scanMode) {
        ScanConfigTemplateDTO template = new ScanConfigTemplateDTO();
        template.setLanguage("java源码");
        template.setEngine("内置引擎");
        template.setSecurityLevel(1);
        template.setSendEmail("否");
        template.setGitBranch("main");
        template.setDefaultScanMode(scanMode);
        return template;
    }

    private boolean invokeResolveOverwrite(BatchSystemScanRequest request, ScanConfigTemplateDTO template) {
        return (Boolean) ReflectionTestUtils.invokeMethod(
                service, "resolveOverwrite", request, template);
    }

    private boolean invokeResolveForceGitRefresh(BatchSystemScanRequest request, ScanConfigTemplateDTO template) {
        return (Boolean) ReflectionTestUtils.invokeMethod(
                service, "resolveForceGitRefresh", request, template);
    }

    private ProjectConfigDTO invokeBuildProjectConfig(System system, ProjectDTO project,
            ScanConfigTemplateDTO template, BatchSystemScanRequest request) {
        try {
            Method method = BatchSystemScanServiceImpl.class.getDeclaredMethod(
                    "buildProjectConfig",
                    System.class,
                    ProjectDTO.class,
                    ScanConfigTemplateDTO.class,
                    BatchSystemScanRequest.class);
            method.setAccessible(true);
            return (ProjectConfigDTO) method.invoke(service, system, project, template, request);
        } catch (Exception e) {
            throw new AssertionError("无法调用批量扫描项目配置构造方法", e);
        }
    }

    private ProjectDTO invokeCreateOrReuseProject(System system, ScanConfigTemplateDTO template,
            BatchSystemScanRequest request, Long jobId) {
        try {
            Method method = BatchSystemScanServiceImpl.class.getDeclaredMethod(
                    "createOrReuseProject",
                    System.class,
                    ScanConfigTemplateDTO.class,
                    BatchSystemScanRequest.class,
                    Long.class);
            method.setAccessible(true);
            return (ProjectDTO) method.invoke(service, system, template, request, jobId);
        } catch (Exception e) {
            throw new AssertionError("无法调用批量扫描项目构造方法", e);
        }
    }

    private ScanConfigTemplateDTO invokeResolveTemplate(BatchSystemScanRequest request) {
        try {
            Method method = BatchSystemScanServiceImpl.class.getDeclaredMethod(
                    "resolveTemplate", BatchSystemScanRequest.class);
            method.setAccessible(true);
            return (ScanConfigTemplateDTO) method.invoke(service, request);
        } catch (Exception e) {
            throw new AssertionError("无法调用批量扫描模板解析方法", e);
        }
    }
}
