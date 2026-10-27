package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.audit.AuditTaskProcessor;
import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.license.LicenseGuard;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptionsCodec;
import com.codeaudit.code_audit_backend.scan.incremental.ScanScopeVersionService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * TODO-184 polyglot fan-out 子任务幂等语义单测。
 *
 * <p>核心回归：同制品重扫时，终态失败（failed/timeout/cancelled）的历史子任务
 * 不得被静默复用（否则次语言扫描永久缺失——项目 87 NODE_SAST 子任务在 worker
 * 通道故障时代失败一次后，其后每次重扫都复用死任务），必须重建新任务重跑；
 * 健康状态（pending/running/success）仍按幂等键复用；显式引擎与 fanout 触发源
 * 的跳过语义保持不变。</p>
 */
class ScanPipelineServicePolyglotFanOutTest {

    private static final String SHA_64 = "ea51b65405e24b827fee939eef5dbebfe92abdf7ff19636fb712e768928f0628";

    private final AuditTaskRepository auditTaskRepository = mock(AuditTaskRepository.class);
    private final ProjectService projectService = mock(ProjectService.class);
    private final AuditTaskProcessor auditTaskProcessor = mock(AuditTaskProcessor.class);
    private final ScanOptionsCodec scanOptionsCodec = mock(ScanOptionsCodec.class);
    private final FileInfoService fileInfoService = mock(FileInfoService.class);
    private final CallGraphRuntimeConfig callGraphRuntimeConfig = mock(CallGraphRuntimeConfig.class);
    private final ScanScopeVersionService scanScopeVersionService = mock(ScanScopeVersionService.class);
    private final ArtifactLanguageDetectionService artifactLanguageDetectionService =
            mock(ArtifactLanguageDetectionService.class);

    private ScanPipelineService service;

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() {
        service = new ScanPipelineService(
                auditTaskRepository, projectService, mock(ProjectConfigService.class),
                auditTaskProcessor, mock(LicenseGuard.class), scanOptionsCodec,
                fileInfoService, callGraphRuntimeConfig, scanScopeVersionService,
                artifactLanguageDetectionService);
        org.springframework.test.util.ReflectionTestUtils.setField(service, "polyglotFanoutEnabled", true);
    }

    private AuditTaskDTO primary(String triggerSource) throws Exception {
        Path artifact = Files.createTempFile(tempDir, "artifact-", ".zip");
        AuditTaskDTO primary = new AuditTaskDTO();
        primary.setProjectId(87L);
        primary.setEngine("INTERNAL");
        primary.setTriggerSource(triggerSource);
        primary.setRevision("latest");
        primary.setName("scan-latest");
        primary.setFilePath(artifact.toString());
        primary.setFileUuid(artifact.getFileName().toString());
        primary.setArtifactSha256(SHA_64);
        primary.setArtifactSize(23406776L);
        primary.setOverwriteScan(true);
        primary.setSkipCallGraph(true);
        primary.setTimeoutSeconds(600);
        return primary;
    }

    private ProjectConfigDTO javaConfig() {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setLanguage("java");
        return config;
    }

    private ArtifactLanguageDetectionService.DetectionResult javaPlusJavascript() {
        ArtifactLanguageDetectionService.DetectionResult detection =
                new ArtifactLanguageDetectionService.DetectionResult();
        detection.getLanguages().add("java");
        detection.getLanguages().add("javascript");
        return detection;
    }

    private void stubHappyInfra() {
        when(projectService.getProjectEntityById(87L)).thenReturn(mock(Project.class));
        when(scanOptionsCodec.encode(any())).thenReturn("{}");
        when(callGraphRuntimeConfig.resolvedUnpackMaxDepth()).thenReturn(8);
        when(auditTaskRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(artifactLanguageDetectionService.detect(any())).thenReturn(javaPlusJavascript());
    }

    @Test
    void 终态失败子任务重建新任务重跑() throws Exception {
        AuditTask failedChild = mock(AuditTask.class);
        when(failedChild.getStatus()).thenReturn(AuditTask.TaskStatus.failed);
        when(failedChild.getId()).thenReturn(403L);
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.of(failedChild));
        stubHappyInfra();

        service.maybeFanOutPolyglotTasks(primary("web-ui"), javaConfig(), null);

        ArgumentCaptor<AuditTask> captor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository, times(1)).save(captor.capture());
        AuditTask saved = captor.getValue();
        assertEquals("NODE_SAST", saved.getEngine());
        assertEquals(ScanPipelineService.POLYGLOT_FANOUT_TRIGGER, saved.getTriggerSource());
        assertEquals(AuditTask.TaskStatus.pending, saved.getStatus());
        // 幂等键必带时间戳后缀（不复用 failed 任务的历史键，必落新行）
        assertTrue(saved.getIdempotencyKey().startsWith("87:" + SHA_64 + ":NODE_SAST"),
                "重建任务幂等键应基于同制品同引擎: " + saved.getIdempotencyKey());
        assertNotEquals("87:" + SHA_64 + ":NODE_SAST", saved.getIdempotencyKey(),
                "重建任务幂等键须有时间戳后缀区别于历史键");
        verify(auditTaskProcessor, times(1)).processAuditTask(any());
    }

    @Test
    void timeout与cancelled同样重建() throws Exception {
        for (AuditTask.TaskStatus terminal : new AuditTask.TaskStatus[] {
                AuditTask.TaskStatus.timeout, AuditTask.TaskStatus.cancelled}) {
            AuditTask deadChild = mock(AuditTask.class);
            when(deadChild.getStatus()).thenReturn(terminal);
            when(deadChild.getId()).thenReturn(403L);
            when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                    .thenReturn(Optional.of(deadChild));
            stubHappyInfra();

            service.maybeFanOutPolyglotTasks(primary("web-ui"), javaConfig(), null);
        }
        verify(auditTaskRepository, times(2)).save(any(AuditTask.class));
    }

    @Test
    void 健康状态子任务按幂等键复用() throws Exception {
        AuditTask runningChild = mock(AuditTask.class);
        when(runningChild.getStatus()).thenReturn(AuditTask.TaskStatus.running);
        when(runningChild.getId()).thenReturn(410L);
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.of(runningChild));

        service.maybeFanOutPolyglotTasks(primary("web-ui"), javaConfig(), null);

        verify(auditTaskRepository, never()).save(any(AuditTask.class));
        verify(auditTaskProcessor, never()).processAuditTask(any());
    }

    @Test
    void 无历史子任务落新任务() throws Exception {
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(anyString()))
                .thenReturn(Optional.empty());
        stubHappyInfra();

        service.maybeFanOutPolyglotTasks(primary("web-ui"), javaConfig(), null);

        verify(auditTaskRepository, times(1)).save(any(AuditTask.class));
        verify(auditTaskProcessor, times(1)).processAuditTask(any());
    }

    @Test
    void 显式引擎与fanout触发源仍跳过() throws Exception {
        service.maybeFanOutPolyglotTasks(primary("web-ui"), javaConfig(), "INTERNAL");
        service.maybeFanOutPolyglotTasks(primary(ScanPipelineService.POLYGLOT_FANOUT_TRIGGER),
                javaConfig(), null);

        verify(artifactLanguageDetectionService, never()).detect(any());
        verify(auditTaskRepository, never()).save(any(AuditTask.class));
    }
}
