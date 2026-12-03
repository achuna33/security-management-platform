package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import java.util.Collections;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 批次发起即创建动态会话（scene=batch_audit:{jobId}）的接线契约：
 * 会话创建成功 → 响应携带 sessionId；创建失败 → 降级为无会话批次，不阻断审计。
 * 另含发起防重（createAndStartOrAttach）：项目级互斥，已有进行中批次则复用、不新建。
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

    // ── 发起防重（createAndStartOrAttach）：项目级互斥，已有进行中批次则复用、不新建 ──

    private AiAuditBatchJob activeJob(long id, AiAuditBatchJob.JobStatus status, String optionsJson) {
        AiAuditBatchJob job = new AiAuditBatchJob();
        job.setId(id);
        job.setProjectId(68L);
        job.setStatus(status);
        job.setOptionsJson(optionsJson);
        return job;
    }

    private AiChatSession session(long id) {
        AiChatSession session = new AiChatSession();
        session.setId(id);
        return session;
    }

    @Test
    void 已有进行中批次_不新建并复用该批次及其会话() {
        when(jobRepository.findTopByProjectIdAndStatusOrderByCreatedAtDesc(
                68L, AiAuditBatchJob.JobStatus.running))
                .thenReturn(Optional.of(activeJob(9000L, AiAuditBatchJob.JobStatus.running,
                        "{\"skipAudited\":false,\"force\":false,\"trigger\":\"auto-fallback\"}")));
        when(aiChatSessionService.listChatSessions(68L, "batch_audit:9000"))
                .thenReturn(Collections.singletonList(session(8800L)));

        AiAuditBatchJobService.BatchJobStartResult result =
                service.createAndStartOrAttach(68L, false, true, 0, null);

        assertTrue(result.isAttached());
        assertEquals(Long.valueOf(9000L), result.getJobId());
        assertEquals(Long.valueOf(8800L), result.getChatSessionId());
        // 请求的是全量重审，但被复用的批次是增量批次——口径必须如实回报为增量
        assertFalse(result.isAttachedJobForce());
        verify(jobRepository, never()).save(any(AiAuditBatchJob.class));
        verify(orchestrator, never())
                .auditBatch(any(HitDefectAuditOptions.class), any(JobHitDefectAuditProgressReporter.class));
    }

    @Test
    void 进行中批次为排队态_同样复用并如实回报其口径() {
        // 查重顺序：先 running 后 pending——严格桩下两步都要有定义
        when(jobRepository.findTopByProjectIdAndStatusOrderByCreatedAtDesc(
                68L, AiAuditBatchJob.JobStatus.running)).thenReturn(Optional.<AiAuditBatchJob>empty());
        when(jobRepository.findTopByProjectIdAndStatusOrderByCreatedAtDesc(
                68L, AiAuditBatchJob.JobStatus.pending))
                .thenReturn(Optional.of(activeJob(9004L, AiAuditBatchJob.JobStatus.pending,
                        "{\"skipAudited\":false,\"force\":true}")));
        when(aiChatSessionService.listChatSessions(68L, "batch_audit:9004"))
                .thenReturn(Collections.<AiChatSession>emptyList());

        AiAuditBatchJobService.BatchJobStartResult result =
                service.createAndStartOrAttach(68L, true, false, 0, null);

        assertTrue(result.isAttached());
        assertEquals(Long.valueOf(9004L), result.getJobId());
        assertTrue(result.isAttachedJobForce());
        // 被复用批次的会话已不在（如被删除）：降级为无会话，仍不新建
        assertNull(result.getChatSessionId());
        verify(jobRepository, never()).save(any(AiAuditBatchJob.class));
    }

    @Test
    void 兜底点名批次_已有进行中批次同样不新建() {
        when(jobRepository.findTopByProjectIdAndStatusOrderByCreatedAtDesc(
                68L, AiAuditBatchJob.JobStatus.running))
                .thenReturn(Optional.of(activeJob(9000L, AiAuditBatchJob.JobStatus.running, null)));
        when(aiChatSessionService.listChatSessions(68L, "batch_audit:9000"))
                .thenReturn(Collections.singletonList(session(8800L)));

        AiAuditBatchJobService.BatchJobStartResult result =
                service.createAndStartOrAttachWithDefectIds(68L, Collections.singletonList(161075L), 0);

        assertTrue(result.isAttached());
        assertEquals(Long.valueOf(9000L), result.getJobId());
        assertFalse(result.isAttachedJobForce());
        verify(jobRepository, never()).save(any(AiAuditBatchJob.class));
    }

    @Test
    void 无进行中批次_照常新建() {
        stubJobSave(9003L);
        when(aiChatSessionService.resolveSystemIdByProject(68L)).thenReturn(5L);
        when(aiChatSessionService.createChatSession(eq(5L), eq(68L), eq("batch_audit:9003"),
                contains("批量审计"), eq("batch-audit"))).thenReturn(session(8803L));

        AiAuditBatchJobService.BatchJobStartResult result =
                service.createAndStartOrAttach(68L, true, false, 0, null);

        assertFalse(result.isAttached());
        assertEquals(Long.valueOf(9003L), result.getJobId());
        assertEquals(Long.valueOf(8803L), result.getChatSessionId());
        verify(orchestrator, org.mockito.Mockito.timeout(2000))
                .auditBatch(any(HitDefectAuditOptions.class), any(JobHitDefectAuditProgressReporter.class));
    }

    /** 栅栏等待：对端未到达（持锁时第二个线程进不了临界区）或栅栏已破均放行。 */
    private static void awaitQuietly(java.util.concurrent.CyclicBarrier barrier) {
        try {
            barrier.await(300, java.util.concurrent.TimeUnit.MILLISECONDS);
        } catch (Exception ignored) {
            // 超时 / 栅栏已破：放行
        }
    }

    @Test
    void 并发发起_查重与新建同锁_只建一批() throws Exception {
        // 仓库桩模拟 DB：save 落库后对进行中查询可见。查重桩设栅栏——两个线程都进入查重后才放行，
        // 查重与新建不同锁时二者必然双双查到「无进行中批次」而各建一批；持锁时第二个线程进不了
        // 临界区，第一个线程等不到对端、超时放行即可
        java.util.concurrent.atomic.AtomicReference<AiAuditBatchJob> persisted =
                new java.util.concurrent.atomic.AtomicReference<AiAuditBatchJob>();
        java.util.concurrent.CyclicBarrier bothChecking = new java.util.concurrent.CyclicBarrier(2);
        when(jobRepository.save(any(AiAuditBatchJob.class))).thenAnswer(inv -> {
            AiAuditBatchJob job = inv.getArgument(0);
            job.setId(9100L);
            persisted.set(job);
            return job;
        });
        when(jobRepository.findTopByProjectIdAndStatusOrderByCreatedAtDesc(
                eq(68L), any(AiAuditBatchJob.JobStatus.class)))
                .thenAnswer(inv -> {
                    // 先读后等：读的是「进入查重那一刻」的库内状态（对端此时必然还没建批）
                    AiAuditBatchJob job = persisted.get();
                    awaitQuietly(bothChecking);
                    return job != null && job.getStatus() == inv.<AiAuditBatchJob.JobStatus>getArgument(1)
                            ? Optional.of(job) : Optional.<AiAuditBatchJob>empty();
                });
        lenient().when(aiChatSessionService.resolveSystemIdByProject(68L)).thenReturn(5L);
        lenient().when(aiChatSessionService.createChatSession(anyLong(), anyLong(), any(), any(), any()))
                .thenReturn(session(8100L));
        lenient().when(aiChatSessionService.listChatSessions(68L, "batch_audit:9100"))
                .thenReturn(Collections.singletonList(session(8100L)));

        java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(2);
        try {
            java.util.concurrent.Future<AiAuditBatchJobService.BatchJobStartResult> first = pool.submit(
                    () -> {
                        go.await();
                        return service.createAndStartOrAttach(68L, true, false, 0, null);
                    });
            java.util.concurrent.Future<AiAuditBatchJobService.BatchJobStartResult> second = pool.submit(
                    () -> {
                        go.await();
                        return service.createAndStartOrAttach(68L, true, false, 0, null);
                    });
            go.countDown();
            AiAuditBatchJobService.BatchJobStartResult r1 = first.get(10, java.util.concurrent.TimeUnit.SECONDS);
            AiAuditBatchJobService.BatchJobStartResult r2 = second.get(10, java.util.concurrent.TimeUnit.SECONDS);

            assertEquals(r1.getJobId(), r2.getJobId(), "两次并发发起应落到同一批次");
            assertEquals(1, (r1.isAttached() ? 1 : 0) + (r2.isAttached() ? 1 : 0), "恰有一次复用、一次新建");
            verify(jobRepository, times(1)).save(any(AiAuditBatchJob.class));
        } finally {
            pool.shutdownNow();
        }
    }
}
