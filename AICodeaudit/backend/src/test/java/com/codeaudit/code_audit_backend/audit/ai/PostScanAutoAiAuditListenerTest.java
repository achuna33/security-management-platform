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
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 扫描成功 → 自动发起 AI 审计监听器单测：闸门（全局开关/前置扫描/项目总开关/批次防重/待审非空）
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
    @Mock
    private AuditTaskService auditTaskService;

    private PostScanAutoAiAuditListener listener;

    @BeforeEach
    void setUp() {
        listener = new PostScanAutoAiAuditListener(
                aiAuditBatchJobService, aiAuditBatchJobRepository,
                projectConfigService, vulnerabilityService, auditTaskService);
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
        when(aiAuditBatchJobService.createAndStartOrAttach(68L, true, false, 0, null))
                .thenReturn(new AiAuditBatchJobService.BatchJobStartResult(9901L, 8801L));

        listener.onScanTaskSucceeded(event());

        verify(aiAuditBatchJobService).createAndStartOrAttach(68L, true, false, 0, null);
    }

    @Test
    void 项目未显式开启AI审计_不派发() {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(null));

        listener.onScanTaskSucceeded(event());

        verify(aiAuditBatchJobService, never()).createAndStartOrAttach(anyLong(), eq(true), eq(false), eq(0), any());
    }

    @Test
    void 项目关闭AI审计_不派发() {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(false));

        listener.onScanTaskSucceeded(event());

        verify(aiAuditBatchJobService, never()).createAndStartOrAttach(anyLong(), eq(true), eq(false), eq(0), any());
    }

    @Test
    void 已有进行中批次_不叠加派发() {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(true));
        when(aiAuditBatchJobRepository.findTopByProjectIdAndStatusOrderByCreatedAtDesc(
                eq(68L), eq(AiAuditBatchJob.JobStatus.pending)))
                .thenReturn(Optional.of(new AiAuditBatchJob()));

        listener.onScanTaskSucceeded(event());

        verify(aiAuditBatchJobService, never()).createAndStartOrAttach(anyLong(), eq(true), eq(false), eq(0), any());
    }

    @Test
    void 无待审漏洞_不派发() {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(true));
        noActiveJob();
        when(vulnerabilityService.getVulnerabilitiesByProjectId(68L))
                .thenReturn(Collections.singletonList(auditedVuln(1L)));

        listener.onScanTaskSucceeded(event());

        verify(aiAuditBatchJobService, never()).createAndStartOrAttach(anyLong(), eq(true), eq(false), eq(0), any());
    }

    @Test
    void 全局旁路开关关闭_不派发() {
        ReflectionTestUtils.setField(listener, "autoStartAfterScan", false);

        listener.onScanTaskSucceeded(event());

        verify(projectConfigService, never()).getProjectConfigByProjectId(anyLong());
        verify(aiAuditBatchJobService, never()).createAndStartOrAttach(anyLong(), eq(true), eq(false), eq(0), any());
    }

    @Test
    void 前置扫描成功_批次由发起方显式创建_不自动派发() {
        // AI 审计工作台「发起批量审计」的前置扫描：发起方会在扫描成功后显式创建批次，
        // 这里再派发就是同一动作派发两遍（2026-11-27 实证：2 个批量审计 + 2 个巡检会话）
        listener.onScanTaskSucceeded(new ScanTaskSucceededEvent(this, 323L, 68L,
                ScanTaskSucceededEvent.TRIGGER_AI_AUDIT_PRESCAN));

        verifyNoInteractions(projectConfigService, vulnerabilityService, auditTaskService,
                aiAuditBatchJobRepository);
        verify(aiAuditBatchJobService, never()).createAndStartOrAttach(
                anyLong(), anyBoolean(), anyBoolean(), anyInt(), any());
        verify(aiAuditBatchJobService, never()).createAndStartOrAttachWithDefectIds(anyLong(), any(), anyInt());
    }

    @Test
    void 普通扫描触发源_照常自动派发() {
        // triggerSource 非空但不是前置扫描（如扫描页 web-ui）：不得被前置扫描闸门误伤
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(true));
        noActiveJob();
        when(vulnerabilityService.getVulnerabilitiesByProjectId(68L))
                .thenReturn(Collections.singletonList(unauditedVuln(2L)));
        when(aiAuditBatchJobService.createAndStartOrAttach(68L, true, false, 0, null))
                .thenReturn(new AiAuditBatchJobService.BatchJobStartResult(9904L, 8804L));

        listener.onScanTaskSucceeded(new ScanTaskSucceededEvent(this, 323L, 68L, "web-ui"));

        verify(aiAuditBatchJobService).createAndStartOrAttach(68L, true, false, 0, null);
    }

    @Test
    void 监听器内部异常_不外抛() {
        when(projectConfigService.getProjectConfigByProjectId(68L))
                .thenThrow(new IllegalStateException("db down"));

        assertDoesNotThrow(() -> listener.onScanTaskSucceeded(event()));
        verify(aiAuditBatchJobService, never()).createAndStartOrAttach(anyLong(), eq(true), eq(false), eq(0), any());
    }

    @Test
    void 候选全低于阈值但未审_兜底点名派发topN() {
        ReflectionTestUtils.setField(listener, "fallbackTopN", 2);
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(true));
        noActiveJob();
        VulnerabilityDTO high = candidateVuln(1L, "HIGH", 0.45D);
        VulnerabilityDTO criticalHigh = candidateVuln(2L, "CRITICAL", 0.45D);
        VulnerabilityDTO criticalLow = candidateVuln(3L, "CRITICAL", 0.4D);
        when(vulnerabilityService.getVulnerabilitiesByProjectId(68L))
                .thenReturn(Arrays.asList(high, criticalHigh, criticalLow, auditedVuln(4L)));
        when(aiAuditBatchJobService.createAndStartOrAttachWithDefectIds(eq(68L), any(), eq(0)))
                .thenReturn(new AiAuditBatchJobService.BatchJobStartResult(9902L, 8802L));

        listener.onScanTaskSucceeded(event());

        // 常规增量批次不派发（阈值口径候选为0）
        verify(aiAuditBatchJobService, never()).createAndStartOrAttach(anyLong(), eq(true), eq(false), eq(0), any());
        // 兜底批次：按 严重级(CRITICAL 优先) → 置信度降序 → id 升序 取 topN=2
        verify(aiAuditBatchJobService).createAndStartOrAttachWithDefectIds(68L, Arrays.asList(2L, 3L), 0);
    }

    @Test
    void 候选全低于阈值且兜底关闭_不派发() {
        ReflectionTestUtils.setField(listener, "fallbackTopN", 0);
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(true));
        noActiveJob();
        when(vulnerabilityService.getVulnerabilitiesByProjectId(68L))
                .thenReturn(Collections.singletonList(candidateVuln(1L, "HIGH", 0.45D)));

        listener.onScanTaskSucceeded(event());

        verify(aiAuditBatchJobService, never()).createAndStartOrAttach(anyLong(), eq(true), eq(false), eq(0), any());
        verify(aiAuditBatchJobService, never()).createAndStartOrAttachWithDefectIds(anyLong(), any(), anyInt());
    }

    @Test
    void 阈值内有待审候选_走常规批次不做兜底() {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(true));
        noActiveJob();
        when(vulnerabilityService.getVulnerabilitiesByProjectId(68L))
                .thenReturn(Arrays.asList(auditedVuln(1L), unauditedVuln(2L)));
        when(aiAuditBatchJobService.createAndStartOrAttach(68L, true, false, 0, null))
                .thenReturn(new AiAuditBatchJobService.BatchJobStartResult(9903L, 8803L));

        listener.onScanTaskSucceeded(event());

        verify(aiAuditBatchJobService).createAndStartOrAttach(68L, true, false, 0, null);
        verify(aiAuditBatchJobService, never()).createAndStartOrAttachWithDefectIds(anyLong(), any(), anyInt());
    }

    /** 未审且显式低置信（模拟快速引擎 CANDIDATE 产物），阈值口径下不可入选 */
    private VulnerabilityDTO candidateVuln(Long id, String severity, Double confidence) {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setId(id);
        dto.setSeverity(severity);
        dto.setConfidenceScore(confidence);
        return dto;
    }

    // ── round2 修复（2026-11-17）：落库尾流防护 ────────────────────────────────

    private com.codeaudit.code_audit_backend.model.AuditTask taskWithSummary(int persisted) {
        com.codeaudit.code_audit_backend.model.AuditTask task =
                new com.codeaudit.code_audit_backend.model.AuditTask();
        task.setId(323L);
        task.setResultSummary("{\"persistedVulnerabilities\":" + persisted + "}");
        return task;
    }

    /** 事件瞬间行数 < result_summary 持久化数（dedecms 0/160 竞态形态）：不得同步派发空批。 */
    @org.junit.jupiter.api.Test
    void persistNotReadyDefersDispatchInsteadOfEmptyBatch() {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(Boolean.TRUE));
        when(aiAuditBatchJobRepository.findTopByProjectIdAndStatusOrderByCreatedAtDesc(anyLong(), any()))
                .thenReturn(Optional.empty());
        // 事件瞬间只读到 0 行（dedecms 实测形态），任务摘要声称已持久化 160
        when(vulnerabilityService.getVulnerabilitiesByProjectId(68L))
                .thenReturn(Collections.emptyList());
        when(auditTaskService.getAuditTaskEntityById(323L)).thenReturn(taskWithSummary(160));
        ReflectionTestUtils.setField(listener, "persistWaitSeconds", 0);

        assertDoesNotThrow(() -> listener.onScanTaskSucceeded(event()));
        // 同步路径绝不创建批次（修复前：立即建 0/0 空转批）
        verify(aiAuditBatchJobService, never()).createAndStartOrAttach(anyLong(), org.mockito.ArgumentMatchers.anyBoolean(),
                org.mockito.ArgumentMatchers.anyBoolean(), anyInt(), any());
    }
}
