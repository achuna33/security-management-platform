package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 批次发起即创建动态会话（scene=batch_audit:{jobId}）的接线契约：
 * 会话创建成功 → 响应携带 sessionId；创建失败 → 降级为无会话批次，不阻断审计。
 */
@ExtendWith(MockitoExtension.class)
class AiAuditBatchJobServiceCreateTest {

    @Mock
    private AiAuditBatchJobRepository jobRepository;
    @Mock
    private HitDefectAuditOrchestrator orchestrator;
    @Mock
    private AiAuditLogService aiAuditLogService;
    @Mock
    private AiChatSessionService aiChatSessionService;

    private AiAuditBatchJobService service;

    @BeforeEach
    void setUp() {
        service = new AiAuditBatchJobService(jobRepository, orchestrator, aiAuditLogService,
                aiChatSessionService);
    }

    private void stubJobSave(long jobId) {
        when(jobRepository.save(any(AiAuditBatchJob.class))).thenAnswer(inv -> {
            AiAuditBatchJob job = inv.getArgument(0);
            job.setId(jobId);
            return job;
        });
    }

    @Test
    void 发起批次同步创建动态会话并回传sessionId() {
        stubJobSave(9001L);
        when(aiChatSessionService.resolveSystemIdByProject(68L)).thenReturn(5L);
        AiChatSession session = new AiChatSession();
        session.setId(8801L);
        when(aiChatSessionService.createChatSession(eq(5L), eq(68L), eq("batch_audit:9001"),
                contains("批量审计"), eq("batch-audit"))).thenReturn(session);

        AiAuditBatchJobService.BatchJobStartResult result = service.createAndStart(68L, true, false, 0);

        assertEquals(Long.valueOf(9001L), result.getJobId());
        assertEquals(Long.valueOf(8801L), result.getChatSessionId());
        verify(orchestrator, org.mockito.Mockito.timeout(2000))
                .auditBatch(any(HitDefectAuditOptions.class), any(JobHitDefectAuditProgressReporter.class));
    }

    @Test
    void 会话创建失败降级为无会话批次() {
        stubJobSave(9002L);
        when(aiChatSessionService.resolveSystemIdByProject(68L)).thenReturn(5L);
        when(aiChatSessionService.createChatSession(anyLong(), anyLong(), any(), any(), any()))
                .thenThrow(new RuntimeException("db down"));

        AiAuditBatchJobService.BatchJobStartResult result = service.createAndStart(68L, true, false, 0);

        assertEquals(Long.valueOf(9002L), result.getJobId());
        assertNull(result.getChatSessionId());
        verify(orchestrator, org.mockito.Mockito.timeout(2000))
                .auditBatch(any(HitDefectAuditOptions.class), any(JobHitDefectAuditProgressReporter.class));
    }
}
