package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * PR-H1 §8.2c：hit-defect 批次三态计数——onSaved 逐条累计（与报告期
 * conclusionBucketOf 同口径：不是漏洞/误报→误报、人工复核→复核、其余非空→确认），
 * onDone 写入 resultSummary（confirmedCount/reviewCount/falsePositiveCount）。
 */
class JobHitDefectAuditProgressReporterThreeStateTest {

    @SuppressWarnings("unchecked")
    private static AiAuditBatchJobRepository capturingRepo(String[] capturedSummary) {
        AiAuditBatchJobRepository repo = mock(AiAuditBatchJobRepository.class);
        AiAuditBatchJob job = new AiAuditBatchJob();
        when(repo.findById(any())).thenReturn(Optional.of(job));
        doAnswer(inv -> {
            AiAuditBatchJob j = inv.getArgument(0);
            capturedSummary[0] = j.getResultSummary();
            return j;
        }).when(repo).save(any(AiAuditBatchJob.class));
        return repo;
    }

    private static HitDefectAuditSavedPayload saved(String conclusion) {
        return HitDefectAuditSavedPayload.builder()
                .defectId(1L)
                .aiAuditConclusion(conclusion)
                .build();
    }

    @Test
    void threeStateCountsLandInResultSummary() {
        String[] captured = new String[1];
        JobHitDefectAuditProgressReporter reporter = new JobHitDefectAuditProgressReporter(
                1L, capturingRepo(captured), new AtomicBoolean(false));

        reporter.onSaved(saved("是，存在漏洞"));
        reporter.onSaved(saved("存在漏洞（链路走通）"));
        reporter.onSaved(saved("不是漏洞，已参数化"));
        reporter.onSaved(saved("需要人工复核"));
        reporter.onSaved(saved(null));
        reporter.onSaved(saved("  "));

        reporter.onDone(HitDefectAuditBatchResult.builder()
                .total(6).processed(5).status("done").build());

        ArgumentCaptor<AiAuditBatchJob> captor = ArgumentCaptor.forClass(AiAuditBatchJob.class);
        // onDone 的 updateJob 最后一次 save 携带 resultSummary
        JSONObject summary = JSON.parseObject(captured[0]);
        assertEquals(2, summary.getIntValue("confirmedCount"));
        assertEquals(1, summary.getIntValue("reviewCount"));
        assertEquals(1, summary.getIntValue("falsePositiveCount"));
        assertEquals(6, summary.getIntValue("total"));
        assertEquals("done", summary.getString("status"));
    }

    /**
     * 2026-12-04（批次 #229 实例）：INV-1 守门失败收尾 onDone(status=failed)——
     * 作业行状态 failed、计数/进度对齐终态（不再保留运行期路径口径累计的倒挂数字）、
     * errorMessage 由随后的 onError 落库（onDone 不覆写）。
     */
    @Test
    void failedDoneMapsJobFailedAndOverwritesRuntimeCounters() {
        AiAuditBatchJob[] lastSaved = new AiAuditBatchJob[1];
        AiAuditBatchJobRepository repo = mock(AiAuditBatchJobRepository.class);
        AiAuditBatchJob job = new AiAuditBatchJob();
        // 运行期路径口径累计（倒挂态：完成 60 / 失败 42 / 总数 21）
        job.setTotalCount(21);
        job.setProcessedCount(60);
        job.setFailedCount(42);
        job.setProgressPercent(78);
        when(repo.findById(any())).thenReturn(Optional.of(job));
        doAnswer(inv -> {
            lastSaved[0] = inv.getArgument(0);
            return lastSaved[0];
        }).when(repo).save(any(AiAuditBatchJob.class));
        JobHitDefectAuditProgressReporter reporter = new JobHitDefectAuditProgressReporter(
                1L, repo, new AtomicBoolean(false));

        reporter.onDone(HitDefectAuditBatchResult.builder()
                .total(21).processed(16).skippedCount(0).failedCount(5)
                .status("failed").build());
        reporter.onError("本批有 40 个必检项未完成审计…");

        assertEquals(AiAuditBatchJob.JobStatus.failed, lastSaved[0].getStatus());
        assertEquals(Integer.valueOf(100), lastSaved[0].getProgressPercent());
        assertEquals(Integer.valueOf(21), lastSaved[0].getTotalCount());
        assertEquals(Integer.valueOf(16), lastSaved[0].getProcessedCount());
        assertEquals(Integer.valueOf(5), lastSaved[0].getFailedCount());
        assertEquals("本批有 40 个必检项未完成审计…", lastSaved[0].getErrorMessage());
    }
}
