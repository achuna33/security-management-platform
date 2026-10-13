package com.codeaudit.code_audit_backend.audit.ai;

import java.util.Arrays;
import java.util.Collections;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import com.codeaudit.code_audit_backend.audit.ScanTaskSucceededEvent;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 扫描成功 → 自动发起 AI 审计监听器单测：四道闸门（全局开关/项目总开关/批次防重/待审非空）
 * 与异常不外抛的行为契约验证。
 */
@ExtendWith(MockitoExtension.class)
class PostScanAutoAiAuditListenerTest {

    @Mock
    private AiAuditBatchJobService aiAuditBatchJobService;
    @Mock
    private AiAuditBatchJobRepository aiAuditBatchJobRepository;
    @Mock
    private ProjectConfigService projectConfigService;
    @Mock
    private VulnerabilityService vulnerabilityService;

    private PostScanAutoAiAuditListener listener;

    @BeforeEach
    void setUp() {
        listener = new PostScanAutoAiAuditListener(
                aiAuditBatchJobService, aiAuditBatchJobRepository,
                projectConfigService, vulnerabilityService);
        ReflectionTestUtils.setField(listener, "autoStartAfterScan", true);
    }

    private ScanTaskSucceededEvent event() {
        return new ScanTaskSucceededEvent(this, 323L, 68L);
    }

    private ProjectConfigDTO config(Boolean aiAuditEnabled) {
        ProjectConfigDTO dto = new ProjectConfigDTO();
        dto.setProjectId(68L);
        dto.setAiAuditEnabled(aiAuditEnabled);
        return dto;
    }

    private VulnerabilityDTO unauditedVuln(Long id) {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setId(id);
        // 无 confidenceScore/proofStatus → effectiveAuditConfidence 兜底 0.5，与默认阈值持平可入选
        return dto;
    }

    private VulnerabilityDTO auditedVuln(Long id) {
        VulnerabilityDTO dto = unauditedVuln(id);
        dto.setAiAuditConclusion("确认有效");
        return dto;
    }

    private void noActiveJob() {
        when(aiAuditBatchJobRepository.findTopByProjectIdAndStatusOrderByCreatedAtDesc(
                anyLong(), any(AiAuditBatchJob.JobStatus.class)))
                .thenReturn(Optional.empty());
    }

    @Test
    void 开启AI审计且有待审漏洞_自动发起增量批次() {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(true));
        noActiveJob();
        when(vulnerabilityService.getVulnerabilitiesByProjectId(68L))
                .thenReturn(Arrays.asList(auditedVuln(1L), unauditedVuln(2L), unauditedVuln(3L)));
        when(aiAuditBatchJobService.createAndStart(68L, true, false, 0))
                .thenReturn(new AiAuditBatchJobService.BatchJobStartResult(9901L, 8801L));

        listener.onScanTaskSucceeded(event());

        verify(aiAuditBatchJobService).createAndStart(68L, true, false, 0);
    }

    @Test
    void 项目未显式开启AI审计_不派发() {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(null));

        listener.onScanTaskSucceeded(event());

        verify(aiAuditBatchJobService, never()).createAndStart(anyLong(), eq(true), eq(false), eq(0));
    }

    @Test
    void 项目关闭AI审计_不派发() {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(false));

        listener.onScanTaskSucceeded(event());

        verify(aiAuditBatchJobService, never()).createAndStart(anyLong(), eq(true), eq(false), eq(0));
    }

    @Test
    void 已有进行中批次_不叠加派发() {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(true));
        when(aiAuditBatchJobRepository.findTopByProjectIdAndStatusOrderByCreatedAtDesc(
                eq(68L), eq(AiAuditBatchJob.JobStatus.pending)))
                .thenReturn(Optional.of(new AiAuditBatchJob()));

        listener.onScanTaskSucceeded(event());

        verify(aiAuditBatchJobService, never()).createAndStart(anyLong(), eq(true), eq(false), eq(0));
    }

    @Test
    void 无待审漏洞_不派发() {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(true));
        noActiveJob();
        when(vulnerabilityService.getVulnerabilitiesByProjectId(68L))
                .thenReturn(Collections.singletonList(auditedVuln(1L)));

        listener.onScanTaskSucceeded(event());

        verify(aiAuditBatchJobService, never()).createAndStart(anyLong(), eq(true), eq(false), eq(0));
    }

    @Test
    void 全局旁路开关关闭_不派发() {
        ReflectionTestUtils.setField(listener, "autoStartAfterScan", false);

        listener.onScanTaskSucceeded(event());

        verify(projectConfigService, never()).getProjectConfigByProjectId(anyLong());
        verify(aiAuditBatchJobService, never()).createAndStart(anyLong(), eq(true), eq(false), eq(0));
    }

    @Test
    void 监听器内部异常_不外抛() {
        when(projectConfigService.getProjectConfigByProjectId(68L))
                .thenThrow(new IllegalStateException("db down"));

        assertDoesNotThrow(() -> listener.onScanTaskSucceeded(event()));
        verify(aiAuditBatchJobService, never()).createAndStart(anyLong(), eq(true), eq(false), eq(0));
    }
}
