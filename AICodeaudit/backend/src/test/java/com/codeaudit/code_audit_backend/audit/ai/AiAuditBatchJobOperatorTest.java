package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Collections;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 批次在请求线程上发起、在工作线程上执行：整批事件的操作人都取自 {@link LogUtils#resolveUsername()}，
 * 发起人必须在请求线程上解析、并让执行批次的工作线程代行，否则整批事件都记成 anonymous。
 */
@ExtendWith(MockitoExtension.class)
class AiAuditBatchJobOperatorTest {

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
        when(jobRepository.save(any(AiAuditBatchJob.class))).thenAnswer(inv -> {
            AiAuditBatchJob job = inv.getArgument(0);
            job.setId(9101L);
            return job;
        });
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void batchThreadActsAsTheOperatorWhoStartedList() {
        loginAs("alice");
        AtomicReference<String> seenInsideBatch = new AtomicReference<String>();
        doAnswer(inv -> {
            seenInsideBatch.set(LogUtils.resolveUsername());
            return null;
        }).when(orchestrator).auditBatch(any(HitDefectAuditOptions.class),
                any(JobHitDefectAuditProgressReporter.class));

        service.createAndStart(68L, true, false, 0);

        verify(orchestrator, timeout(2000))
                .auditBatch(any(HitDefectAuditOptions.class), any(JobHitDefectAuditProgressReporter.class));
        assertEquals("alice", seenInsideBatch.get());
    }

    @Test
    void systemStartedBatchStaysAnonymous() {
        // 扫描后的自动兜底批次没有登录态：不该凭空出现操作人
        AtomicReference<String> seenInsideBatch = new AtomicReference<String>();
        doAnswer(inv -> {
            seenInsideBatch.set(LogUtils.resolveUsername());
            return null;
        }).when(orchestrator).auditBatch(any(HitDefectAuditOptions.class),
                any(JobHitDefectAuditProgressReporter.class));

        service.createAndStartWithDefectIds(68L, Collections.singletonList(5L), 0);

        verify(orchestrator, timeout(2000))
                .auditBatch(any(HitDefectAuditOptions.class), any(JobHitDefectAuditProgressReporter.class));
        assertEquals("anonymous", seenInsideBatch.get());
    }

    private static void loginAs(String username) {
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(username, "n/a", Collections.emptyList()));
    }
}
