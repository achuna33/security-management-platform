package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.audit.AuditTaskProcessor;
import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.ScanTaskCreateRequest;
import com.codeaudit.code_audit_backend.license.LicenseGuard;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptionsCodec;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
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

    private ScanPipelineService scanPipelineService;

    @BeforeEach
    void setUp() {
        scanPipelineService = new ScanPipelineService(
                auditTaskRepository,
                projectService,
                projectConfigService,
                auditTaskProcessor,
                licenseGuard,
                scanOptionsCodec);
        doNothing().when(licenseGuard).requireValid();
    }

    @Test
    void createScanTaskResult_ciRequest_replaysExistingSuccessTask() {
        AuditTask existing = successTask(10L, "42:latest:INTERNAL");
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(projectConfig());
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc("42:latest:INTERNAL"))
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
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc("42:latest:INTERNAL"))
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
        assertFalse(Boolean.TRUE.equals(saved.getOverwriteScan()));
        verify(auditTaskProcessor).processAuditTask(99L);
    }

    @Test
    void createScanTaskResult_overwriteRescan_createsNewTaskWithOverwriteFlag() {
        AuditTask existing = successTask(10L, "42:latest:INTERNAL");
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(projectConfig());
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc("42:latest:INTERNAL"))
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
    void createScanTaskResult_webUiRescan_rejectsWhenAnotherTaskIsRunning() {
        AuditTask running = runningTask(11L, "42:latest:INTERNAL");
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(PROJECT_ID), any()))
                .thenReturn(false);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(projectConfig());
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc("42:latest:INTERNAL"))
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
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc("42:latest:INTERNAL"))
                .thenReturn(Optional.of(running));

        ScanTaskCreateRequest request = baseRequest();
        request.setTriggerSource("ci");
        request.setOverwrite(false);
        request.setForce(false);

        ScanTaskCreateResult result = scanPipelineService.createScanTaskResult(request);

        assertTrue(result.isReplayed());
        assertEquals(11L, result.getTask().getId().longValue());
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
