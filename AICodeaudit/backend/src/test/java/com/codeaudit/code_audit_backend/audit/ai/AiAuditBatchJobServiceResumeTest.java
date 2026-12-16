package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityAuditPathRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 2026-12 暂停续跑：resumePausedJob（派生续跑批次 + resumedToJobId 防重复续跑）与
 * requestCancel（暂停批次放弃出口：挂起行转人工复核）的契约。
 */
@ExtendWith(MockitoExtension.class)
class AiAuditBatchJobServiceResumeTest {

    @Mock
    private AiAuditBatchJobRepository jobRepository;
    @Mock
    private HitDefectAuditOrchestrator orchestrator;
    @Mock
    private AiAuditLogService aiAuditLogService;
    @Mock
    private AiChatSessionService aiChatSessionService;
    @Mock
    private VulnerabilityAuditPathRepository auditPathRepository;
    @Mock
    private VulnerabilityAuditPathService vulnerabilityAuditPathService;

    private AiAuditBatchJobService service;

    @BeforeEach
    void setUp() {
        service = new AiAuditBatchJobService(jobRepository, orchestrator, aiAuditLogService,
                aiChatSessionService);
        ReflectionTestUtils.setField(service, "auditPathRepository", auditPathRepository);
        ReflectionTestUtils.setField(service, "vulnerabilityAuditPathService", vulnerabilityAuditPathService);
    }

    private AiAuditBatchJob pausedJob(long id) {
        AiAuditBatchJob job = new AiAuditBatchJob();
        job.setId(id);
        job.setProjectId(68L);
        job.setStatus(AiAuditBatchJob.JobStatus.paused);
        job.setOptionsJson("{\"skipAudited\":false,\"force\":false,\"concurrency\":4}");
        job.setResultSummary("{\"status\":\"paused\",\"pausedCount\":2,"
                + "\"pausedDefectIds\":[15265,15266],\"budgetMaxTokens\":5000000,"
                + "\"budgetUsedTokens\":5001234}");
        return job;
    }

    @Test
    void resumeDerivesNewJobWithPausedOnlyDispatchAndMarksOldJob() {
        AiAuditBatchJob paused = pausedJob(9001L);
        when(jobRepository.findById(9001L)).thenReturn(Optional.of(paused));
        when(jobRepository.save(any(AiAuditBatchJob.class))).thenAnswer(inv -> {
            AiAuditBatchJob job = inv.getArgument(0);
            if (job.getId() == null) {
                job.setId(9100L);
            }
            return job;
        });
        when(aiChatSessionService.resolveSystemIdByProject(68L)).thenReturn(5L);
        when(aiChatSessionService.createChatSession(anyLong(), anyLong(), any(), any(), any()))
                .thenThrow(new RuntimeException("会话创建失败不阻断"));

        AiAuditBatchJobService.BatchJobStartResult result = service.resumePausedJob(9001L);

        assertEquals(Long.valueOf(9100L), result.getJobId());
        // 新批次 options：续跑语义齐备（编排器/前端可溯）
        ArgumentCaptor<AiAuditBatchJob> savedCaptor = ArgumentCaptor.forClass(AiAuditBatchJob.class);
        verify(jobRepository, org.mockito.Mockito.atLeastOnce()).save(savedCaptor.capture());
        AiAuditBatchJob derived = savedCaptor.getAllValues().stream()
                .filter(j -> j.getId() != null && j.getId() == 9100L).findFirst().orElse(null);
        assertNotNull(derived);
        assertTrue(derived.getOptionsJson().contains("\"trigger\":\"budget-resume\""));
        assertTrue(derived.getOptionsJson().contains("\"pausedPathsOnly\":true"));
        assertTrue(derived.getOptionsJson().contains("\"resumedFromJobId\":9001"));
        assertTrue(derived.getOptionsJson().contains("15265"));
        // 旧批次标记续跑去向
        assertTrue(paused.getOptionsJson().contains("\"resumedToJobId\":9100"));
        // 派发选项：pausedPathsOnly + 点名清单
        ArgumentCaptor<HitDefectAuditOptions> optsCaptor =
                ArgumentCaptor.forClass(HitDefectAuditOptions.class);
        verify(orchestrator, timeout(2000)).auditBatch(optsCaptor.capture(),
                any(JobHitDefectAuditProgressReporter.class));
        assertTrue(optsCaptor.getValue().isPausedPathsOnly());
        assertEquals(2, optsCaptor.getValue().getDefectIds().size());
    }

    @Test
    void resumeRejectsNonPausedAndAlreadyResumedJobs() {
        AiAuditBatchJob running = pausedJob(9002L);
        running.setStatus(AiAuditBatchJob.JobStatus.running);
        when(jobRepository.findById(9002L)).thenReturn(Optional.of(running));
        assertThrows(IllegalStateException.class, () -> service.resumePausedJob(9002L));

        AiAuditBatchJob resumed = pausedJob(9003L);
        resumed.setOptionsJson("{\"resumedToJobId\":9101}");
        when(jobRepository.findById(9003L)).thenReturn(Optional.of(resumed));
        assertThrows(IllegalStateException.class, () -> service.resumePausedJob(9003L));
    }

    @Test
    void cancelPausedJobFinalizesPausedRowsToManualReview() {
        AiAuditBatchJob paused = pausedJob(9004L);
        when(jobRepository.findById(9004L)).thenReturn(Optional.of(paused));
        when(jobRepository.save(any(AiAuditBatchJob.class))).thenAnswer(inv -> inv.getArgument(0));
        when(vulnerabilityAuditPathService.finalizePausedAsNeedsReview(
                anyCollection(), eq(BatchBudgetBreaker.TRIP_CODE), anyString(), any()))
                .thenReturn(2);

        service.requestCancel(9004L);

        assertEquals(AiAuditBatchJob.JobStatus.cancelled, paused.getStatus());
        ArgumentCaptor<java.util.Collection<Long>> idsCaptor = ArgumentCaptor.forClass(
                (Class) java.util.Collection.class);
        verify(vulnerabilityAuditPathService).finalizePausedAsNeedsReview(
                idsCaptor.capture(), eq(BatchBudgetBreaker.TRIP_CODE), anyString(), any());
        assertTrue(idsCaptor.getValue().containsAll(java.util.Arrays.asList(15265L, 15266L)));
    }

    @Test
    void resumeFallsBackToProjectPausedPathScanWhenSummaryMissing() {
        AiAuditBatchJob paused = pausedJob(9005L);
        paused.setResultSummary(null);
        when(jobRepository.findById(9005L)).thenReturn(Optional.of(paused));
        when(jobRepository.save(any(AiAuditBatchJob.class))).thenAnswer(inv -> {
            AiAuditBatchJob job = inv.getArgument(0);
            if (job.getId() == null) {
                job.setId(9102L);
            }
            return job;
        });
        when(aiChatSessionService.resolveSystemIdByProject(68L)).thenReturn(5L);
        com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath row =
                new com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath();
        row.setVulnerabilityId(15265L);
        row.setStatus(VulnerabilityAuditPathService.STATUS_PAUSED);
        when(auditPathRepository.findByProjectIdAndActiveTrue(68L))
                .thenReturn(java.util.Collections.singletonList(row));

        AiAuditBatchJobService.BatchJobStartResult result = service.resumePausedJob(9005L);

        assertNotNull(result.getJobId());
        ArgumentCaptor<HitDefectAuditOptions> optsCaptor =
                ArgumentCaptor.forClass(HitDefectAuditOptions.class);
        verify(orchestrator, timeout(2000)).auditBatch(optsCaptor.capture(),
                any(JobHitDefectAuditProgressReporter.class));
        assertEquals(java.util.Collections.singletonList(15265L), optsCaptor.getValue().getDefectIds());
    }
}
