package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.finding.CrossStreamMergeService;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Optional;
import java.util.concurrent.ScheduledExecutorService;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * TODO-228 / W4-2（INV-P9）：配额暂停后的续跑——新建作业接续，原批次已有终态结论的入口不重审；
 * 缓审 / 失败 / 复核的入口重审；非暂停批次与已续跑过的批次拒绝重复续跑。
 */
@ExtendWith({MockitoExtension.class, OutputCaptureExtension.class})
class EntryPatrolJobResumeTest {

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
    private final java.util.Map<Long, EntryPatrolJob> store = new java.util.HashMap<Long, EntryPatrolJob>();

    @BeforeEach
    void setUp() {
        service = new EntryPatrolJobService(jobRepository, resultRepository, entryPatrolOrchestrator,
                entryPatrolSettingsService, aiChatSessionService, entryInventoryService,
                crossStreamMergeService, findingMergeService, entryPatrolDeepAuditService);
        org.mockito.Mockito.lenient().when(jobRepository.save(any(EntryPatrolJob.class))).thenAnswer(invocation -> {
            EntryPatrolJob job = invocation.getArgument(0);
            if (job.getId() == null) {
                job.setId(154L);
            }
            store.put(job.getId(), job);
            return job;
        });
        // 新作业提交执行前会按 id 回读 optionsJson（取续跑跳过集）——回读须拿到已保存的作业
        org.mockito.Mockito.lenient().when(jobRepository.findById(anyLong())).thenAnswer(invocation ->
                Optional.ofNullable(store.get(invocation.<Long>getArgument(0))));
    }

    private EntryPatrolJob job(EntryPatrolJob.JobStatus status, String optionsJson) {
        EntryPatrolJob job = new EntryPatrolJob();
        job.setId(153L);
        job.setProjectId(68L);
        job.setStatus(status);
        job.setOptionsJson(optionsJson);
        store.put(153L, job);
        return job;
    }

    private static EntryPatrolResult row(String logicalId, String verdict, String detail) {
        return row(logicalId, null, verdict, detail);
    }

    private static EntryPatrolResult row(String logicalId, String filePath, String verdict, String detail) {
        EntryPatrolResult row = new EntryPatrolResult();
        row.setLogicalId(logicalId);
        row.setFilePath(filePath);
        row.setVerdict(verdict);
        row.setDetail(detail);
        return row;
    }

    @Test
    void 续跑暂停的批次_新作业只跳过原批次已有终态结论的入口() {
        job(EntryPatrolJob.JobStatus.paused,
                "{\"concurrency\":2,\"priorityFloor\":1,\"maxEntries\":50}");
        when(resultRepository.findLatestRowsByJobId(153L)).thenReturn(Arrays.asList(
                row("Orders.java#close#1", "confirmed", null),
                row("Cart.java#list#2", "rejected", "不是漏洞"),
                row("Ops.java#cache#3", "skipped", "QUOTA_PAUSE: 已达到 5 小时的使用上限"),
                row("Refund.java#ticket#4", "review", "需人工复核"),
                row("File.java#download#5", "failed", "超时")));

        EntryPatrolJobService.PatrolJobStartResult resumed = service.resume(153L);

        assertEquals(Long.valueOf(154L), resumed.getJobId());
        verify(entryPatrolOrchestrator, org.mockito.Mockito.timeout(2000)).patrolBatch(
                org.mockito.ArgumentMatchers.argThat(options -> options != null
                        && Long.valueOf(154L).equals(options.getJobId())
                        && Long.valueOf(68L).equals(options.getProjectId())
                        && Integer.valueOf(2).equals(options.getConcurrency())
                        && Integer.valueOf(1).equals(options.getPriorityFloor())
                        && Integer.valueOf(50).equals(options.getMaxEntries())
                        && new HashSet<String>(Arrays.asList("Orders.java#close#1", "Cart.java#list#2"))
                                .equals(options.getSkipLogicalIds())),
                any(JobEntryPatrolProgressReporter.class));
        verify(jobRepository).save(org.mockito.ArgumentMatchers.argThat(saved -> Long.valueOf(153L).equals(saved.getId())
                && String.valueOf(saved.getOptionsJson()).contains("\"resumedToJobId\":154")));
    }

    /**
     * 工作台整改第 27 条：PHP 的逻辑键是「类名@方法」，不同文件里的同名入口共用一个键。
     * 续跑跳过集按「逻辑键 + 文件路径」记——admin 的那个入口已确认不重审，api 的那个是复核，要重审。
     */
    @Test
    void 续跑时同名不同文件的入口各算各的_只跳过已有终态结论的那一个() {
        job(EntryPatrolJob.JobStatus.paused,
                "{\"concurrency\":1,\"priorityFloor\":1,\"maxEntries\":50}");
        when(resultRepository.findLatestRowsByJobId(153L)).thenReturn(Arrays.asList(
                row("Order@Delete", "app/admin/controller/Order.php", "confirmed", null),
                row("Order@Delete", "app/api/controller/Order.php", "review", "需人工复核")));

        service.resume(153L);

        verify(entryPatrolOrchestrator, org.mockito.Mockito.timeout(2000)).patrolBatch(
                org.mockito.ArgumentMatchers.argThat(options -> options != null
                        && Long.valueOf(154L).equals(options.getJobId())
                        && new HashSet<String>(Collections.singletonList(
                                "Order@Delete|app/admin/controller/Order.php")).equals(options.getSkipLogicalIds())),
                any(JobEntryPatrolProgressReporter.class));
    }

    @Test
    void 非暂停的批次不能续跑() {
        job(EntryPatrolJob.JobStatus.success, "{}");

        IllegalStateException error = assertThrows(IllegalStateException.class, () -> service.resume(153L));

        assertTrue(error.getMessage().startsWith("JOB_NOT_PAUSABLE"), error.getMessage());
        verifyNoInteractions(entryPatrolOrchestrator);
        verify(resultRepository, never()).findLatestRowsByJobId(any());
    }

    @Test
    void 已续跑过的批次不重复续跑() {
        job(EntryPatrolJob.JobStatus.paused, "{\"resumedToJobId\":154}");

        IllegalStateException error = assertThrows(IllegalStateException.class, () -> service.resume(153L));

        assertTrue(error.getMessage().startsWith("JOB_ALREADY_RESUMED"), error.getMessage());
        verifyNoInteractions(entryPatrolOrchestrator);
    }

    /** 已取消 / 正常完成的批次也会走到登记点：不是配额暂停就什么都不做，更不能告警成配额耗尽。 */
    @Test
    void 已取消或正常完成的批次不登记自动续跑也不告警配额暂停(CapturedOutput output) {
        ReflectionTestUtils.setField(service, "quotaAutoResume", true);
        job(EntryPatrolJob.JobStatus.cancelled, "{}").setResultSummary(
                "{\"total\":145,\"confirmed\":0,\"skipped\":145,\"failed\":0,\"state\":\"已取消\"}");

        service.scheduleAutoResume(153L);

        assertTrue(output.getOut().indexOf("配额耗尽暂停") < 0, "实际输出: " + output.getOut());
        assertNull(ReflectionTestUtils.getField(service, "autoResumeScheduler"), "未创建到点续跑调度器");
    }

    @Test
    void 配额暂停且无重置时刻的批次只告警不登记续跑(CapturedOutput output) {
        ReflectionTestUtils.setField(service, "quotaAutoResume", true);
        job(EntryPatrolJob.JobStatus.paused, "{}").setResultSummary(
                "{\"total\":145,\"paused\":1,\"deferred\":60,\"pauseReason\":\"已达到 5 小时的使用上限\"}");

        service.scheduleAutoResume(153L);

        assertTrue(output.getOut().contains("等待手动续跑 jobId=153"), "实际输出: " + output.getOut());
        assertNull(ReflectionTestUtils.getField(service, "autoResumeScheduler"));
    }

    @Test
    void 配额暂停且有重置时刻的批次登记到点续跑() {
        ReflectionTestUtils.setField(service, "quotaAutoResume", true);
        long resumeAt = System.currentTimeMillis() + 3_600_000L;
        try {
            job(EntryPatrolJob.JobStatus.paused, "{}").setResultSummary(
                    "{\"total\":145,\"paused\":1,\"deferred\":60,\"resumeAt\":" + resumeAt + "}");

            service.scheduleAutoResume(153L);

            // 调度器只在真正登记到点任务时创建
            assertNotNull(ReflectionTestUtils.getField(service, "autoResumeScheduler"), "到点续跑任务已登记");
            verifyNoInteractions(entryPatrolOrchestrator);
        } finally {
            ScheduledExecutorService scheduler =
                    (ScheduledExecutorService) ReflectionTestUtils.getField(service, "autoResumeScheduler");
            if (scheduler != null) {
                scheduler.shutdownNow();
                ReflectionTestUtils.setField(service, "autoResumeScheduler", null);
            }
        }
    }
}
