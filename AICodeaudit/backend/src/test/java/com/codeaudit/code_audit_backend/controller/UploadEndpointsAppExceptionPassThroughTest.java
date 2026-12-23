package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.worker.WorkerLogStore;
import com.codeaudit.code_audit_backend.audit.AuditTaskProcessor;
import com.codeaudit.code_audit_backend.exception.GlobalExceptionHandler;
import com.codeaudit.code_audit_backend.scan.ScanArtifactIngestService;
import com.codeaudit.code_audit_backend.scan.ScanPipelineService;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanRuntimeMetrics;
import com.codeaudit.code_audit_backend.scan.incremental.ProjectScanModeService;
import com.codeaudit.code_audit_backend.service.ArtifactIngestService;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import com.codeaudit.code_audit_backend.service.CallGraphSettingsService;
import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup;

/**
 * 三个代码包上传入口对业务异常的透传：入库服务抛平台上传上限（AppException 413）时，
 * 控制器的兜底 catch 不能把它压成 500「上传失败」——状态码与统一失败体要原样到达调用方。
 */
class UploadEndpointsAppExceptionPassThroughTest {

    private final ScanArtifactIngestService scanArtifactIngestService = mock(ScanArtifactIngestService.class);
    private final ArtifactIngestService artifactIngestService = mock(ArtifactIngestService.class);

    @BeforeEach
    void stubIngestToExceedPlatformLimit() throws Exception {
        AppException limitExceeded = new AppException(ErrorCode.PAYLOAD_TOO_LARGE,
                "代码包 10.0MB 超过平台上限 5MB（可在「平台设置 → 上传限制」调整），请精简后重试");
        when(scanArtifactIngestService.ingest(any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any())).thenThrow(limitExceeded);
        when(artifactIngestService.ingest(any(), any(), any(), any(), anyLong())).thenThrow(limitExceeded);
    }

    @Test
    void filesUploadKeeps413() throws Exception {
        MockMvc mockMvc = standaloneSetup(new FileUploadController(
                null, null, null, null, null, null, null, null, null, artifactIngestService))
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();

        mockMvc.perform(multipart("/api/files/upload").file(file()))
                .andExpect(status().isPayloadTooLarge())
                .andExpect(jsonPath("$.errorCode").value("PAYLOAD_TOO_LARGE"))
                .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.containsString("平台设置")));
    }

    @Test
    void auditTaskUploadKeeps413() throws Exception {
        AuditTaskController controller = new AuditTaskController(
                mock(AuditTaskService.class),
                mock(AuditTaskProcessor.class),
                scanArtifactIngestService,
                mock(IncrementalScanRuntimeMetrics.class),
                mock(WorkerLogStore.class),
                null,
                null);
        MockMvc mockMvc = standaloneSetup(controller)
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();

        mockMvc.perform(multipart("/api/audit-tasks/upload").file(file())
                        .param("name", "ci").param("scanType", "sast").param("projectId", "1"))
                .andExpect(status().isPayloadTooLarge())
                .andExpect(jsonPath("$.errorCode").value("PAYLOAD_TOO_LARGE"));
    }

    @Test
    void ciIngestKeeps413() throws Exception {
        ScanTaskController controller = new ScanTaskController(
                mock(ScanPipelineService.class),
                scanArtifactIngestService,
                mock(CallGraphSettingsService.class),
                mock(ProjectScanModeService.class));
        MockMvc mockMvc = standaloneSetup(controller)
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();

        mockMvc.perform(multipart("/api/scan-tasks/ingest").file(file())
                        .param("projectId", "1").param("revision", "rev-1"))
                .andExpect(status().isPayloadTooLarge())
                .andExpect(jsonPath("$.errorCode").value("PAYLOAD_TOO_LARGE"));
    }

    private static MockMultipartFile file() {
        return new MockMultipartFile("file", "src.zip", "application/zip", new byte[]{'P', 'K', 3, 4});
    }
}
