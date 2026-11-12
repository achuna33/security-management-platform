package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.finding.CrossStreamMergeService;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 启动恢复器契约（gold-diff dev1 基准 2026-11-12 踩坑）：巡检批次为内存队列 Runnable，
 * 重启即死信。三分支——running 未取消标记 failed / pending 未取消按 optionsJson 快照重入队 /
 * pending 已取消落定 cancelled；另附进度上报 0..100 夹取（实测溢出 200%）。
 */
@ExtendWith(MockitoExtension.class)
class EntryPatrolJobRecoveryTest {

    @Mock
    private EntryPatrolJobRepository jobRepository;
    @Mock
    private EntryPatrolResultRepository resultRepository;
    @Mock
    private EntryPatrolOrchestrator entryPatrolOrchestrator;
    @Mock
    private EntryPatrolSettingsService entryPatrolSettingsService;
    @Mock
    private AiChatSessionService aiChatSessionService;
    @Mock
    private EntryInventoryService entryInventoryService;
    @Mock
    private CrossStreamMergeService crossStreamMergeService;
    @Mock
    private FindingMergeService findingMergeService;
    @Mock
    private EntryPatrolDeepAuditService entryPatrolDeepAuditService;

    private EntryPatrolJobService service;

    @BeforeEach
    void setUp() {
        service = new EntryPatrolJobService(jobRepository, resultRepository, entryPatrolOrchestrator,
                entryPatrolSettingsService, aiChatSessionService, entryInventoryService,
                crossStreamMergeService, findingMergeService, entryPatrolDeepAuditService);
    }

    private static EntryPatrolJob job(long id, EntryPatrolJob.JobStatus status,
                                      boolean cancelRequested, String optionsJson) {
        EntryPatrolJob job = new EntryPatrolJob();
        job.setId(id);
        job.setProjectId(68L);
        job.setStatus(status);
        job.setCancelRequested(cancelRequested);
        job.setProgressPercent(40);   // 非 0 起点，验证恢复时的重置
        job.setOptionsJson(optionsJson);
        return job;
    }

    @Test
    void 重启时running未取消_标记failed且不重入队() {
        when(jobRepository.findByStatusInOrderByIdAsc(anyCollection()))
                .thenReturn(Collections.singletonList(job(1L, EntryPatrolJob.JobStatus.running, false, null)));

        Map<String, Integer> result = service.recoverInterruptedJobs();

        assertEquals(1, result.get("failed"));
        assertEquals(0, result.get("resubmitted"));
        assertEquals(0, result.get("cancelled"));
        ArgumentCaptor<EntryPatrolJob> captor = ArgumentCaptor.forClass(EntryPatrolJob.class);
        verify(jobRepository).save(captor.capture());
        assertEquals(EntryPatrolJob.JobStatus.failed, captor.getValue().getStatus());
        assertTrue(captor.getValue().getErrorMessage().contains("重启"));
        verifyNoInteractions(entryPatrolOrchestrator);
    }

    @Test
    void pending未取消_按optionsJson快照重入队() {
        when(jobRepository.findByStatusInOrderByIdAsc(anyCollection()))
                .thenReturn(Collections.singletonList(job(2L, EntryPatrolJob.JobStatus.pending, false,
                        "{\"concurrency\":2,\"tokenBudget\":1000}")));

        Map<String, Integer> result = service.recoverInterruptedJobs();

        assertEquals(1, result.get("resubmitted"));
        // 重置保存先于异步执行（进度归零、错误信息清空）
        verify(jobRepository).save(argThat(j -> j.getId() == 2L
                && Integer.valueOf(0).equals(j.getProgressPercent())
                && j.getErrorMessage() == null));
        // 快照参数透传到编排器（异步线程内，timeout 等待）
        verify(entryPatrolOrchestrator, timeout(2000))
                .patrolBatch(argThat(o -> o != null
                        && Long.valueOf(2L).equals(o.getJobId())
                        && Long.valueOf(68L).equals(o.getProjectId())
                        && Integer.valueOf(2).equals(o.getConcurrency())
                        && Long.valueOf(1000L).equals(o.getTokenBudget())),
                        any(JobEntryPatrolProgressReporter.class));
    }

    @Test
    void pending已取消_落定cancelled() {
        when(jobRepository.findByStatusInOrderByIdAsc(anyCollection()))
                .thenReturn(Collections.singletonList(job(3L, EntryPatrolJob.JobStatus.pending, true, null)));

        Map<String, Integer> result = service.recoverInterruptedJobs();

        assertEquals(1, result.get("cancelled"));
        assertEquals(0, result.get("resubmitted"));
        ArgumentCaptor<EntryPatrolJob> captor = ArgumentCaptor.forClass(EntryPatrolJob.class);
        verify(jobRepository).save(captor.capture());
        assertEquals(EntryPatrolJob.JobStatus.cancelled, captor.getValue().getStatus());
        verifyNoInteractions(entryPatrolOrchestrator);
    }

    @Test
    void 过期pending死信_不复活只标failed() {
        // 生产实战教训（2026-11-12）：恢复器曾无差别复活 10-30 的 legacy pending 死信重跑烧 token
        EntryPatrolJob stale = job(4L, EntryPatrolJob.JobStatus.pending, false, null);
        stale.setUpdatedAt(java.time.LocalDateTime.now().minusDays(3));
        when(jobRepository.findByStatusInOrderByIdAsc(anyCollection()))
                .thenReturn(Collections.singletonList(stale));

        Map<String, Integer> result = service.recoverInterruptedJobs();

        assertEquals(1, result.get("failed"));
        assertEquals(0, result.get("resubmitted"));
        ArgumentCaptor<EntryPatrolJob> captor = ArgumentCaptor.forClass(EntryPatrolJob.class);
        verify(jobRepository).save(captor.capture());
        assertEquals(EntryPatrolJob.JobStatus.failed, captor.getValue().getStatus());
        assertTrue(captor.getValue().getErrorMessage().contains("过期"));
        verifyNoInteractions(entryPatrolOrchestrator);
    }

    @Test
    void 进度上报夹取到0到100() {
        when(jobRepository.findById(9L)).thenAnswer(inv -> {
            EntryPatrolJob j = new EntryPatrolJob();
            j.setId(9L);
            return java.util.Optional.of(j);
        });
        JobEntryPatrolProgressReporter reporter = new JobEntryPatrolProgressReporter(
                9L, jobRepository, new AtomicBoolean(false), null, null);

        reporter.onProgress(30, 10);   // 300% → 夹取 100
        reporter.onProgress(3, 10);    // 30%
        reporter.onProgress(-5, 10);   // → 0

        ArgumentCaptor<EntryPatrolJob> captor = ArgumentCaptor.forClass(EntryPatrolJob.class);
        verify(jobRepository, times(3)).save(captor.capture());
        assertEquals(Arrays.asList(100, 30, 0), captor.getAllValues().stream()
                .map(EntryPatrolJob::getProgressPercent).collect(Collectors.toList()));
    }
}
