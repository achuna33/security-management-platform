package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.audit.AuditTaskProcessor;
import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.ScanTaskCreateRequest;
import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.license.LicenseGuard;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptionsCodec;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.scan.incremental.ScanScopeVersionService;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ScanPipelineServiceTest {

    private static final Long PROJECT_ID = 42L;

    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private ProjectService projectService;
    @Mock
    private ProjectConfigService projectConfigService;
    @Mock
    private AuditTaskProcessor auditTaskProcessor;
    @Mock
    private LicenseGuard licenseGuard;
    @Mock
    private ScanOptionsCodec scanOptionsCodec;
    @Mock
    private FileInfoService fileInfoService;
    @Mock
    private ScanScopeVersionService scanScopeVersionService;
    @Mock
    private ArtifactLanguageDetectionService artifactLanguageDetectionService;

    private ScanPipelineService scanPipelineService;

    @BeforeEach
    void setUp() {
        scanPipelineService = new ScanPipelineService(
                auditTaskRepository,
                projectService,
                projectConfigService,
                auditTaskProcessor,
                licenseGuard,
                scanOptionsCodec,
                fileInfoService,
                new CallGraphRuntimeConfig(1, "full"),
                scanScopeVersionService,
                artifactLanguageDetectionService);
        doNothing().when(licenseGuard).requireValid();
        org.mockito.Mockito.lenient().doAnswer(invocation -> {
            ScanOptions options = invocation.getArgument(2);
            options.setRuleSetVersion("rules-v1");
            options.setAnalysisModelVersion("model-v1");
            options.setCallGraphSemanticVersion("graph-v1");
            return null;
        }).when(scanScopeVersionService).capture(anyString(), any(), any(ScanOptions.class));
    }

    @Test
    void createScanTaskResult_ciRequest_replaysExistingSuccessTask() {
        AuditTask existing = successTask(10L, "42:latest:INTERNAL");
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(projectConfig());
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.of(existing));

        ScanTaskCreateRequest request = baseRequest();
        request.setTriggerSource("ci");
        request.setOverwrite(false);
        request.setForce(false);

        ScanTaskCreateResult result = scanPipelineService.createScanTaskResult(request);

        assertTrue(result.isReplayed());
        assertFalse(result.isNewlyCreated());
        assertEquals(10L, result.getTask().getId().longValue());
        verify(auditTaskRepository, never()).save(any(AuditTask.class));
        verify(auditTaskProcessor, never()).processAuditTask(any());
    }

    @Test
    void createScanTaskResult_webUiRescan_createsNewTaskInsteadOfReplayingSuccess() {
        AuditTask existing = successTask(10L, "42:latest:INTERNAL");
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(projectConfig());
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.of(existing));
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(projectEntity());
        when(auditTaskRepository.save(any(AuditTask.class))).thenAnswer(invocation -> {
            AuditTask saved = invocation.getArgument(0);
            saved.setId(99L);
            return saved;
        });

        ScanTaskCreateRequest request = baseRequest();
        request.setTriggerSource("web-ui");
        request.setOverwrite(false);
        request.setForce(true);

        ScanTaskCreateResult result = scanPipelineService.createScanTaskResult(request);

        assertFalse(result.isReplayed());
        assertTrue(result.isNewlyCreated());
        assertEquals(99L, result.getTask().getId().longValue());

        ArgumentCaptor<AuditTask> captor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository).save(captor.capture());
        AuditTask saved = captor.getValue();
        assertTrue(saved.getIdempotencyKey().startsWith("42:latest:INTERNAL:"));
        assertTrue(saved.getIdempotencyKey().contains(":scope="));
        assertFalse(Boolean.TRUE.equals(saved.getOverwriteScan()));
        assertTrue(saved.getScopeFingerprint() != null && !saved.getScopeFingerprint().isEmpty());
        assertEquals(saved.getScopeFingerprint(), result.getTask().getScopeFingerprint());
        verify(auditTaskProcessor).processAuditTask(99L);
    }

    @Test
    void createScanTaskResult_overwriteRescan_createsNewTaskWithOverwriteFlag() {
        AuditTask existing = successTask(10L, "42:latest:INTERNAL");
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(projectConfig());
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.of(existing));
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(projectEntity());
        when(auditTaskRepository.save(any(AuditTask.class))).thenAnswer(invocation -> {
            AuditTask saved = invocation.getArgument(0);
            saved.setId(100L);
            return saved;
        });

        ScanTaskCreateRequest request = baseRequest();
        request.setTriggerSource("web-ui");
        request.setOverwrite(true);
        request.setForce(true);

        ScanTaskCreateResult result = scanPipelineService.createScanTaskResult(request);

        assertFalse(result.isReplayed());
        assertTrue(result.isNewlyCreated());

        ArgumentCaptor<AuditTask> captor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository).save(captor.capture());
        assertTrue(Boolean.TRUE.equals(captor.getValue().getOverwriteScan()));
        verify(auditTaskProcessor).processAuditTask(100L);
    }

    @Test
    void createScanTaskResult_nullOverwrite_doesNotCreateOverwriteTask() {
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(projectConfig());
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.<AuditTask>empty());
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(projectEntity());
        when(auditTaskRepository.save(any(AuditTask.class))).thenAnswer(invocation -> {
            AuditTask saved = invocation.getArgument(0);
            saved.setId(101L);
            return saved;
        });

        ScanTaskCreateRequest request = baseRequest();
        request.setOverwrite(null);

        ScanTaskCreateResult result = scanPipelineService.createScanTaskResult(request);

        assertTrue(result.isNewlyCreated());

        ArgumentCaptor<AuditTask> captor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository).save(captor.capture());
        assertFalse(Boolean.TRUE.equals(captor.getValue().getOverwriteScan()));
        verify(auditTaskProcessor).processAuditTask(101L);
    }

    @Test
    void createScanTaskResult_webUiRescan_rejectsWhenAnotherTaskIsRunning() {
        AuditTask running = runningTask(11L, "42:latest:INTERNAL");
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(projectConfig());
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.of(running));

        ScanTaskCreateRequest request = baseRequest();
        request.setTriggerSource("web-ui");
        request.setOverwrite(true);
        request.setForce(true);

        IllegalStateException ex = assertThrows(
                IllegalStateException.class,
                () -> scanPipelineService.createScanTaskResult(request));
        assertTrue(ex.getMessage().contains("进行中的扫描任务"));
        verify(auditTaskRepository, never()).save(any(AuditTask.class));
    }

    @Test
    void createScanTaskResult_ciRequest_replaysRunningTask() {
        AuditTask running = runningTask(11L, "42:latest:INTERNAL");
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(projectConfig());
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.of(running));

        ScanTaskCreateRequest request = baseRequest();
        request.setTriggerSource("ci");
        request.setOverwrite(false);
        request.setForce(false);

        ScanTaskCreateResult result = scanPipelineService.createScanTaskResult(request);

        assertTrue(result.isReplayed());
        assertEquals(11L, result.getTask().getId().longValue());
    }

    @Test
    void createScanTaskResult_contentSha256_usesArtifactAwareIdempotencyAndPersistsSnapshot() {
        String sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(projectConfig());
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.<AuditTask>empty());
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(projectEntity());
        when(auditTaskRepository.save(any(AuditTask.class))).thenAnswer(invocation -> {
            AuditTask saved = invocation.getArgument(0);
            saved.setId(101L);
            return saved;
        });

        ScanTaskCreateRequest request = baseRequest();
        request.setTriggerSource("ci");
        request.setOverwrite(false);
        request.setContentSha256(sha256.toUpperCase());
        request.setBranchName("feature/login");
        request.setParentRevision("parent-sha");
        request.setParentTaskId(88L);

        ScanTaskCreateResult result = scanPipelineService.createScanTaskResult(request);

        assertTrue(result.isNewlyCreated());
        ArgumentCaptor<AuditTask> captor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository).save(captor.capture());
        AuditTask saved = captor.getValue();
        assertTrue(saved.getIdempotencyKey().startsWith("42:" + sha256 + ":INTERNAL:scope="));
        assertEquals(sha256, saved.getArtifactSha256());
        assertEquals("feature/login", saved.getBranchName());
        assertEquals("parent-sha", saved.getParentRevision());
        assertEquals(88L, saved.getParentTaskId());
        assertTrue(saved.getScopeFingerprint() != null && !saved.getScopeFingerprint().isEmpty());
        verify(auditTaskProcessor).processAuditTask(101L);
    }

    @Test
    void createScanTaskResult_componentScanDisabled_disablesLegacyDependencySnapshot() {
        ProjectConfigDTO config = projectConfig();
        config.setScanDependencies(true);
        config.setScanComponentVulnerabilities(false);
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(config);
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.<AuditTask>empty());
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(projectEntity());
        when(auditTaskRepository.save(any(AuditTask.class))).thenAnswer(invocation -> {
            AuditTask saved = invocation.getArgument(0);
            saved.setId(104L);
            return saved;
        });

        scanPipelineService.createScanTaskResult(baseRequest());

        ArgumentCaptor<ScanOptions> optionsCaptor = ArgumentCaptor.forClass(ScanOptions.class);
        verify(scanOptionsCodec).encode(optionsCaptor.capture());
        ScanOptions persistedOptions = optionsCaptor.getValue();
        assertFalse(Boolean.TRUE.equals(persistedOptions.getScanDependencies()));
        assertFalse(Boolean.TRUE.equals(persistedOptions.getScanComponentVulnerabilities()));
        verify(auditTaskProcessor).processAuditTask(104L);
    }

    @Test
    void createScanTaskResult_sameArtifactWithDifferentScope_usesDifferentIdempotencyKeys() {
        String sha256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        ProjectConfigDTO defaultScope = projectConfig();
        ProjectConfigDTO narrowedScope = projectConfig();
        narrowedScope.setUnzipFileBlacklist("target/generated-sources");
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID))
                .thenReturn(defaultScope, narrowedScope);
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.<AuditTask>empty());
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(projectEntity());
        final long[] nextId = new long[] {201L};
        when(auditTaskRepository.save(any(AuditTask.class))).thenAnswer(invocation -> {
            AuditTask saved = invocation.getArgument(0);
            saved.setId(nextId[0]++);
            return saved;
        });

        ScanTaskCreateRequest first = baseRequest();
        first.setTriggerSource("ci");
        first.setOverwrite(false);
        first.setContentSha256(sha256);
        ScanTaskCreateRequest second = baseRequest();
        second.setTriggerSource("ci");
        second.setOverwrite(false);
        second.setContentSha256(sha256);

        scanPipelineService.createScanTaskResult(first);
        scanPipelineService.createScanTaskResult(second);

        ArgumentCaptor<AuditTask> captor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository, org.mockito.Mockito.times(2)).save(captor.capture());
        String firstKey = captor.getAllValues().get(0).getIdempotencyKey();
        String secondKey = captor.getAllValues().get(1).getIdempotencyKey();
        assertTrue(firstKey.startsWith("42:" + sha256 + ":INTERNAL:scope="));
        assertTrue(secondKey.startsWith("42:" + sha256 + ":INTERNAL:scope="));
        assertFalse(firstKey.equals(secondKey));
    }

    @Test
    void createScanTaskResult_javaDeepConfig_createsTaskWithIndependentEngineCode() {
        ProjectConfigDTO config = projectConfig();
        config.setEngine("JAVA_DEEP");
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(config);
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.<AuditTask>empty());
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(projectEntity());
        when(auditTaskRepository.save(any(AuditTask.class))).thenAnswer(invocation -> {
            AuditTask saved = invocation.getArgument(0);
            saved.setId(102L);
            return saved;
        });

        ScanTaskCreateRequest request = baseRequest();
        request.setOverwrite(false);
        ScanTaskCreateResult result = scanPipelineService.createScanTaskResult(request);

        assertTrue(result.isNewlyCreated());
        ArgumentCaptor<AuditTask> captor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository).save(captor.capture());
        AuditTask saved = captor.getValue();
        assertEquals("JAVA_DEEP", saved.getEngine());
        assertTrue(saved.getIdempotencyKey().startsWith("42:latest:JAVA_DEEP:scope="));
        verify(auditTaskProcessor).processAuditTask(102L);
    }

    @Test
    void createScanTaskResult_goConfig_defaultsToGoDeepAndSkipsJavaCallGraph() {
        ProjectConfigDTO config = goProjectConfig();
        config.setEngine(null);
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(config);
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.<AuditTask>empty());
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(projectEntity());
        when(auditTaskRepository.save(any(AuditTask.class))).thenAnswer(invocation -> {
            AuditTask saved = invocation.getArgument(0);
            saved.setId(103L);
            return saved;
        });

        ScanTaskCreateRequest request = baseRequest();

        ScanTaskCreateResult result = scanPipelineService.createScanTaskResult(request);

        assertTrue(result.isNewlyCreated());
        ArgumentCaptor<AuditTask> captor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository).save(captor.capture());
        AuditTask saved = captor.getValue();
        assertEquals("GO_DEEP", saved.getEngine());
        assertTrue(saved.getIdempotencyKey().startsWith("42:latest:GO_DEEP"));
        assertTrue(Boolean.TRUE.equals(saved.getSkipCallGraph()));
        verify(auditTaskProcessor).processAuditTask(103L);
    }

    @Test
    void createScanTaskResult_goConfigAlwaysSkipsJavaCallGraph() {
        ProjectConfigDTO config = goProjectConfig();
        config.setEngine("Go高精度引擎");
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(config);
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.<AuditTask>empty());
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(projectEntity());
        when(auditTaskRepository.save(any(AuditTask.class))).thenAnswer(invocation -> {
            AuditTask saved = invocation.getArgument(0);
            saved.setId(104L);
            return saved;
        });

        ScanTaskCreateRequest request = baseRequest();
        request.setSkipCallGraph(false);

        scanPipelineService.createScanTaskResult(request);

        ArgumentCaptor<AuditTask> captor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository).save(captor.capture());
        assertTrue(Boolean.TRUE.equals(captor.getValue().getSkipCallGraph()));
        verify(auditTaskProcessor).processAuditTask(104L);
    }

    @Test
    void createScanTaskResult_phpConfig_defaultsToPhpSastAndSkipsJavaCallGraph() {
        ProjectConfigDTO config = phpProjectConfig();
        config.setEngine(null);
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(config);
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.<AuditTask>empty());
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(projectEntity());
        when(auditTaskRepository.save(any(AuditTask.class))).thenAnswer(invocation -> {
            AuditTask saved = invocation.getArgument(0);
            saved.setId(105L);
            return saved;
        });

        ScanTaskCreateResult result = scanPipelineService.createScanTaskResult(baseRequest());

        assertTrue(result.isNewlyCreated());
        ArgumentCaptor<AuditTask> captor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository).save(captor.capture());
        AuditTask saved = captor.getValue();
        assertEquals("PHP_SAST", saved.getEngine());
        assertTrue(saved.getIdempotencyKey().startsWith("42:latest:PHP_SAST"));
        assertTrue(Boolean.TRUE.equals(saved.getSkipCallGraph()));
        verify(auditTaskProcessor).processAuditTask(105L);
    }

    @Test
    void createScanTaskResult_phpConfigAlwaysSkipsJavaCallGraph() {
        ProjectConfigDTO config = phpProjectConfig();
        config.setEngine("PHP内置引擎");
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(config);
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.<AuditTask>empty());
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(projectEntity());
        when(auditTaskRepository.save(any(AuditTask.class))).thenAnswer(invocation -> {
            AuditTask saved = invocation.getArgument(0);
            saved.setId(106L);
            return saved;
        });

        ScanTaskCreateRequest request = baseRequest();
        request.setSkipCallGraph(false);

        scanPipelineService.createScanTaskResult(request);

        ArgumentCaptor<AuditTask> captor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository).save(captor.capture());
        assertEquals("PHP_SAST", captor.getValue().getEngine());
        assertTrue(Boolean.TRUE.equals(captor.getValue().getSkipCallGraph()));
        verify(auditTaskProcessor).processAuditTask(106L);
    }

    @Test
    void createScanTaskResult_goConfigRejectsExplicitInternalEngine() {
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(goProjectConfig());

        ScanTaskCreateRequest request = baseRequest();
        request.setEngine("内置引擎");

        IllegalArgumentException error = assertThrows(
                IllegalArgumentException.class,
                () -> scanPipelineService.createScanTaskResult(request));

        assertTrue(error.getMessage().contains("Go"));
        assertTrue(error.getMessage().contains("默认引擎"));
        verify(auditTaskRepository, never()).save(any(AuditTask.class));
        verify(auditTaskProcessor, never()).processAuditTask(any());
    }

    private ScanTaskCreateRequest baseRequest() {
        ScanTaskCreateRequest request = new ScanTaskCreateRequest();
        request.setProjectId(PROJECT_ID);
        request.setRevision("latest");
        return request;
    }

    private ProjectConfigDTO projectConfig() {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setProjectId(PROJECT_ID);
        config.setEngine("内置引擎");
        config.setFileUuid("artifact.zip");
        return config;
    }

    private ProjectConfigDTO goProjectConfig() {
        ProjectConfigDTO config = projectConfig();
        config.setLanguage("go");
        config.setEngine("CodeQL");
        return config;
    }

    @Test
    void createScanTaskResult_csharpConfig_defaultsToCsharpSastAndSkipsJavaCallGraph() {
        ProjectConfigDTO config = csharpProjectConfig();
        config.setEngine(null);
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(config);
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.<AuditTask>empty());
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(projectEntity());
        when(auditTaskRepository.save(any(AuditTask.class))).thenAnswer(invocation -> {
            AuditTask saved = invocation.getArgument(0);
            saved.setId(107L);
            return saved;
        });

        ScanTaskCreateResult result = scanPipelineService.createScanTaskResult(baseRequest());

        assertTrue(result.isNewlyCreated());
        ArgumentCaptor<AuditTask> captor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository).save(captor.capture());
        AuditTask saved = captor.getValue();
        assertEquals("CSHARP_SAST", saved.getEngine());
        assertFalse("INTERNAL".equals(saved.getEngine()));
        assertTrue(saved.getIdempotencyKey().startsWith("42:latest:CSHARP_SAST"));
        assertTrue(Boolean.TRUE.equals(saved.getSkipCallGraph()));
        verify(auditTaskProcessor).processAuditTask(107L);
    }

    private ProjectConfigDTO csharpProjectConfig() {
        ProjectConfigDTO config = projectConfig();
        config.setLanguage("csharp");
        config.setEngine(null);
        return config;
    }

    private ProjectConfigDTO phpProjectConfig() {
        ProjectConfigDTO config = projectConfig();
        config.setLanguage("php");
        config.setEngine(null);
        return config;
    }

    private Project projectEntity() {
        Project project = new Project();
        project.setId(PROJECT_ID);
        project.setName("demo");
        return project;
    }

    private AuditTask successTask(Long id, String idempotencyKey) {
        AuditTask task = new AuditTask();
        task.setId(id);
        task.setProject(projectEntity());
        task.setName("scan-latest");
        task.setStatus(AuditTask.TaskStatus.success);
        task.setScanType(AuditTask.ScanType.STATIC);
        task.setEngine("INTERNAL");
        task.setRevision("latest");
        task.setIdempotencyKey(idempotencyKey);
        task.setProgressPercent(100);
        task.setProgressStage("COMPLETED");
        return task;
    }

    private AuditTask runningTask(Long id, String idempotencyKey) {
        AuditTask task = successTask(id, idempotencyKey);
        task.setStatus(AuditTask.TaskStatus.running);
        task.setProgressPercent(40);
        task.setProgressStage("SAST_SCAN");
        return task;
    }
}
