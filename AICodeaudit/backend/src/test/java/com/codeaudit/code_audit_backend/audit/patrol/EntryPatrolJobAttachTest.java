package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.finding.CrossStreamMergeService;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 入口巡检发起防重（createAndStartOrAttach）：项目级互斥——已有进行中批次则复用（含其
 * entry_patrol:{jobId} 会话）、不新建；查重与新建同锁，并发发起只建一批。
 * 背景（2026-11-27）：自动派发与手动发起 0.5s 内各建一批，同一入口被两个批次重复审计。
 */
@ExtendWith(MockitoExtension.class)
class EntryPatrolJobAttachTest {

    @Mock private EntryPatrolJobRepository jobRepository;
    @Mock private EntryPatrolResultRepository resultRepository;
    @Mock private EntryPatrolOrchestrator entryPatrolOrchestrator;
    @Mock private EntryPatrolSettingsService entryPatrolSettingsService;
    @Mock private AiChatSessionService aiChatSessionService;
    @Mock private EntryInventoryService entryInventoryService;
    @Mock private CrossStreamMergeService crossStreamMergeService;
    @Mock private FindingMergeService findingMergeService;
    @Mock private EntryPatrolDeepAuditService entryPatrolDeepAuditService;

    private EntryPatrolJobService service;
    private final Map<Long, EntryPatrolJob> store = new ConcurrentHashMap<Long, EntryPatrolJob>();

    @BeforeEach
    void setUp() {
        service = new EntryPatrolJobService(jobRepository, resultRepository, entryPatrolOrchestrator,
                entryPatrolSettingsService, aiChatSessionService, entryInventoryService,
                crossStreamMergeService, findingMergeService, entryPatrolDeepAuditService);
        lenient().when(jobRepository.save(any(EntryPatrolJob.class))).thenAnswer(invocation -> {
            EntryPatrolJob job = invocation.getArgument(0);
            if (job.getId() == null) {
                job.setId(175L);
            }
            store.put(job.getId(), job);
            return job;
        });
        // 新作业提交执行前会按 id 回读 optionsJson——回读须拿到已保存的作业
        lenient().when(jobRepository.findById(anyLong())).thenAnswer(invocation ->
                Optional.ofNullable(store.get(invocation.<Long>getArgument(0))));
    }

    private static EntryPatrolJob activeJob(long id, EntryPatrolJob.JobStatus status) {
        EntryPatrolJob job = new EntryPatrolJob();
        job.setId(id);
        job.setProjectId(68L);
        job.setStatus(status);
        return job;
    }

    private static AiChatSession session(long id) {
        AiChatSession session = new AiChatSession();
        session.setId(id);
        return session;
    }

    @Test
    void 已有进行中批次_不新建并复用该批次及其会话() {
        when(jobRepository.findTopByProjectIdAndStatusInOrderByIdDesc(eq(68L), any()))
                .thenReturn(Optional.of(activeJob(174L, EntryPatrolJob.JobStatus.running)));
        when(aiChatSessionService.listChatSessions(68L, "entry_patrol:174"))
                .thenReturn(Collections.singletonList(session(4068L)));

        EntryPatrolJobService.PatrolJobStartResult result =
                service.createAndStartOrAttach(68L, null, null, null);

        assertTrue(result.isAttached());
        assertEquals(Long.valueOf(174L), result.getJobId());
        assertEquals(Long.valueOf(4068L), result.getChatSessionId());
        verify(jobRepository, never()).save(any(EntryPatrolJob.class));
        verify(entryPatrolOrchestrator, never()).patrolBatch(any(), any());
    }

    @Test
    void 进行中批次为排队态_同样复用_会话缺失时降级为无会话() {
        when(jobRepository.findTopByProjectIdAndStatusInOrderByIdDesc(eq(68L), any()))
                .thenReturn(Optional.of(activeJob(174L, EntryPatrolJob.JobStatus.pending)));
        when(aiChatSessionService.listChatSessions(68L, "entry_patrol:174"))
                .thenReturn(Collections.<AiChatSession>emptyList());

        EntryPatrolJobService.PatrolJobStartResult result =
                service.createAndStartOrAttach(68L, null, null, null, true);

        assertTrue(result.isAttached());
        assertEquals(Long.valueOf(174L), result.getJobId());
        // 被复用批次的会话已不在（如被删除）：降级为无会话，仍不新建
        assertNull(result.getChatSessionId());
        verify(jobRepository, never()).save(any(EntryPatrolJob.class));
    }

    @Test
    void 无进行中批次_照常新建() {
        EntryPatrolJobService.PatrolJobStartResult result =
                service.createAndStartOrAttach(68L, null, null, null);

        assertFalse(result.isAttached());
        assertEquals(Long.valueOf(175L), result.getJobId());
        verify(entryPatrolOrchestrator, timeout(2000)).patrolBatch(any(), any());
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
        java.util.concurrent.atomic.AtomicReference<EntryPatrolJob> persisted =
                new java.util.concurrent.atomic.AtomicReference<EntryPatrolJob>();
        java.util.concurrent.CyclicBarrier bothChecking = new java.util.concurrent.CyclicBarrier(2);
        when(jobRepository.save(any(EntryPatrolJob.class))).thenAnswer(invocation -> {
            EntryPatrolJob job = invocation.getArgument(0);
            job.setId(175L);
            persisted.set(job);
            return job;
        });
        when(jobRepository.findTopByProjectIdAndStatusInOrderByIdDesc(eq(68L), any()))
                .thenAnswer(invocation -> {
                    // 先读后等：读的是「进入查重那一刻」的库内状态（对端此时必然还没建批）
                    EntryPatrolJob job = persisted.get();
                    awaitQuietly(bothChecking);
                    return job != null ? Optional.of(job) : Optional.<EntryPatrolJob>empty();
                });
        lenient().when(aiChatSessionService.listChatSessions(68L, "entry_patrol:175"))
                .thenReturn(Collections.singletonList(session(4071L)));

        java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(2);
        try {
            java.util.concurrent.Future<EntryPatrolJobService.PatrolJobStartResult> first = pool.submit(
                    () -> {
                        go.await();
                        return service.createAndStartOrAttach(68L, null, null, null);
                    });
            java.util.concurrent.Future<EntryPatrolJobService.PatrolJobStartResult> second = pool.submit(
                    () -> {
                        go.await();
                        return service.createAndStartOrAttach(68L, null, null, null);
                    });
            go.countDown();
            EntryPatrolJobService.PatrolJobStartResult r1 =
                    first.get(10, java.util.concurrent.TimeUnit.SECONDS);
            EntryPatrolJobService.PatrolJobStartResult r2 =
                    second.get(10, java.util.concurrent.TimeUnit.SECONDS);

            assertEquals(r1.getJobId(), r2.getJobId(), "两次并发发起应落到同一批次");
            assertEquals(1, (r1.isAttached() ? 1 : 0) + (r2.isAttached() ? 1 : 0), "恰有一次复用、一次新建");
            verify(jobRepository, times(1)).save(any(EntryPatrolJob.class));
        } finally {
            pool.shutdownNow();
        }
    }
}
