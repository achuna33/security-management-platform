package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * TODO-227 / W1：批次终态必须如实——清单里有入口没被巡检、或有入口失败时，作业状态是 {@code partial}
 * 而不是 {@code success}。此前 {@code EntryPatrolJob.JobStatus} 没有部分完成的取值，
 * 作业 153 有 76 个入口被记 failed，作业仍记 success。
 */
class JobEntryPatrolProgressReporterStatusTest {

    private EntryPatrolJobRepository jobRepository;
    private EntryPatrolJob job;
    private JobEntryPatrolProgressReporter reporter;

    @BeforeEach
    void setUp() {
        jobRepository = mock(EntryPatrolJobRepository.class);
        job = new EntryPatrolJob();
        job.setId(153L);
        job.setStatus(EntryPatrolJob.JobStatus.running);
        when(jobRepository.findById(153L)).thenReturn(Optional.of(job));
        when(jobRepository.save(any(EntryPatrolJob.class))).thenAnswer(invocation -> invocation.getArgument(0));
        reporter = new JobEntryPatrolProgressReporter(153L, jobRepository, new AtomicBoolean(false), null, null);
    }

    @Test
    void 清单里有入口未纳入或有入口失败时_作业终态为部分完成() {
        reporter.onEntryDone("a#1", "review", null);
        reporter.onComplete("{\"total\":1,\"confirmed\":0,\"rejected\":0,\"review\":1,\"skipped\":0,\"failed\":0,"
                + "\"coverage\":{\"coverageState\":\"PARTIAL\",\"inventoryTotal\":3,\"selected\":1,\"reused\":0,"
                + "\"excluded\":[{\"reason\":\"PRIORITY_FLOOR\",\"count\":2,\"entries\":[\"b#2\",\"c#3\"]}]}}");

        assertEquals(EntryPatrolJob.JobStatus.partial, job.getStatus());
        assertEquals(100, job.getProgressPercent());
        verify(jobRepository).save(job);
    }

    @Test
    void 清单全部巡检完且无失败时_作业终态为成功() {
        reporter.onEntryDone("a#1", "rejected", null);
        reporter.onComplete("{\"total\":1,\"coverage\":{\"coverageState\":\"COMPLETE\",\"inventoryTotal\":1,"
                + "\"selected\":1,\"reused\":0,\"excluded\":[]}}");

        assertEquals(EntryPatrolJob.JobStatus.success, job.getStatus());
    }

    /** TODO-228 / W4-2（INV-P9）：配额耗尽暂停的批次终态为 paused（可续跑），不被部分完成覆盖。 */
    @Test
    void 供应商配额耗尽暂停的批次终态为暂停() {
        reporter.onComplete("{\"total\":5,\"paused\":true,\"deferred\":3,\"pauseReason\":\"已达到 5 小时的使用上限\","
                + "\"resumeAt\":1763908800000,\"coverage\":{\"coverageState\":\"PARTIAL\",\"inventoryTotal\":5,"
                + "\"selected\":2,\"excluded\":[{\"reason\":\"PROVIDER_QUOTA\",\"count\":3,\"entries\":[]}]}}");

        assertEquals(EntryPatrolJob.JobStatus.paused, job.getStatus());
    }

    @Test
    void 用户取消的批次终态仍是已取消_不被部分完成覆盖() {
        job.setCancelRequested(Boolean.TRUE);
        reporter.onComplete("{\"coverage\":{\"coverageState\":\"PARTIAL\",\"inventoryTotal\":2,\"selected\":0,"
                + "\"reused\":0,\"excluded\":[{\"reason\":\"CANCELLED\",\"count\":2,\"entries\":[\"a#1\",\"b#2\"]}]}}");

        assertEquals(EntryPatrolJob.JobStatus.cancelled, job.getStatus());
    }
}
