package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

@Service
@Slf4j
@RequiredArgsConstructor
public class AiAuditBatchJobService {

    private final AiAuditBatchJobRepository jobRepository;
    private final HitDefectAuditOrchestrator hitDefectAuditOrchestrator;
    private final AiAuditLogService aiAuditLogService;
    private final AiChatSessionService aiChatSessionService;

    private final ConcurrentHashMap<Long, JobHitDefectAuditProgressReporter> activeReporters = new ConcurrentHashMap<>();

    private final ExecutorService jobExecutor = new ThreadPoolExecutor(
            1,
            4,
            60L,
            TimeUnit.SECONDS,
            new LinkedBlockingQueue<Runnable>(32),
            new ThreadPoolExecutor.CallerRunsPolicy()
    );

    /** createAndStart 结果：jobId + 动态会话 id（会话创建失败时 chatSessionId 为 null，不影响批次本身）。 */
    public static final class BatchJobStartResult {
        private final Long jobId;
        private final Long chatSessionId;

        public BatchJobStartResult(Long jobId, Long chatSessionId) {
            this.jobId = jobId;
            this.chatSessionId = chatSessionId;
        }

        public Long getJobId() {
            return jobId;
        }

        public Long getChatSessionId() {
            return chatSessionId;
        }
    }

    public BatchJobStartResult createAndStart(Long projectId, boolean skipAudited, boolean force,
                                              int concurrency) {
        return createAndStart(projectId, skipAudited, force, concurrency, null);
    }

    /**
     * G9（2026-11-04 复核批量排查）：按复核分桶码定向批量重审。
     * 筛选非空时内部固化为重审语义（force）——复核行都有既有结论，增量语义会把它们全部跳过；
     * force 影响的候选面随即被桶筛选收窄到「需要人工复核且桶码匹配」的行。
     */
    public BatchJobStartResult createAndStart(Long projectId, boolean skipAudited, boolean force,
                                              int concurrency, java.util.Set<String> reviewReasonCodes) {
        boolean effectiveForce = force || (reviewReasonCodes != null && !reviewReasonCodes.isEmpty());
        boolean effectiveSkip = effectiveForce ? false : skipAudited;
        AiAuditBatchJob job = new AiAuditBatchJob();
        job.setProjectId(projectId);
        job.setStatus(AiAuditBatchJob.JobStatus.pending);
        JSONObject opts = new JSONObject();
        opts.put("skipAudited", effectiveSkip);
        opts.put("force", effectiveForce);
        opts.put("concurrency", concurrency);
        if (reviewReasonCodes != null && !reviewReasonCodes.isEmpty()) {
            opts.put("reviewReasonCodes", new com.alibaba.fastjson2.JSONArray(reviewReasonCodes).toString());
        }
        job.setOptionsJson(opts.toJSONString());
        job = jobRepository.save(job);

        final Long jobId = job.getId();
        AiAuditLogRecord record = AiAuditLogRecord.of(
                        AiAuditLogEventType.BATCH_JOB_CREATED, AiAuditLogEventType.STATUS_RUNNING)
                .operator(LogUtils.resolveUsername())
                .projectId(projectId)
                .jobId(jobId)
                .scene("defect_audit")
                .detail("skipAudited", effectiveSkip)
                .detail("force", effectiveForce)
                .detail("concurrency", concurrency);
        if (reviewReasonCodes != null && !reviewReasonCodes.isEmpty()) {
            record.detail("reviewReasonCodes", String.join(",", reviewReasonCodes));
        }
        aiAuditLogService.record(record);
        // 批量审计动态会话：批次即会话（scene=batch_audit:{jobId}），供工作台实时展示与回放；
        // 创建失败仅降级为无会话批次，不阻断审计
        AiChatSession batchSession = null;
        try {
            long systemId = aiChatSessionService.resolveSystemIdByProject(projectId);
            String title = "批量审计 · " + new SimpleDateFormat("MM-dd HH:mm").format(new Date());
            batchSession = aiChatSessionService.createChatSession(systemId, projectId,
                    AiAuditRuntimeCacheService.batchAuditScene(jobId), title, "batch-audit");
        } catch (Exception e) {
            log.warn("批量审计动态会话创建失败 jobId={}: {}", jobId, e.getMessage());
        }
        AtomicBoolean cancelled = new AtomicBoolean(false);
        JobHitDefectAuditProgressReporter jobReporter =
                new JobHitDefectAuditProgressReporter(jobId, jobRepository, cancelled);
        if (batchSession != null) {
            jobReporter.addDelegate(new BatchAuditSessionRecorder(aiChatSessionService, batchSession));
        }
        activeReporters.put(jobId, jobReporter);

        HitDefectAuditOptions options = HitDefectAuditOptions.builder()
                .projectId(projectId)
                .scene("defect_audit")
                .skipAudited(effectiveSkip)
                .force(effectiveForce)
                .concurrency(concurrency)
                .reviewReasonCodes(reviewReasonCodes != null ? reviewReasonCodes : java.util.Collections.emptySet())
                .cancelFlag(cancelled)
                .build();

        jobExecutor.submit(() -> {
            try {
                hitDefectAuditOrchestrator.auditBatch(options, jobReporter);
            } catch (Exception e) {
                log.error("AI batch job failed jobId={}: {}", jobId, e.getMessage(), e);
                jobReporter.onError(e.getMessage());
            } finally {
                activeReporters.remove(jobId);
            }
        });

        return new BatchJobStartResult(jobId, batchSession != null ? batchSession.getId() : null);
    }

    public Map<String, Object> getJobStatus(Long jobId) {
        AiAuditBatchJob job = jobRepository.findById(jobId)
                .orElseThrow(() -> new IllegalArgumentException("job not found: " + jobId));
        Map<String, Object> m = new HashMap<>();
        m.put("jobId", job.getId());
        m.put("projectId", job.getProjectId());
        m.put("status", job.getStatus() != null ? job.getStatus().name() : null);
        m.put("progressPercent", job.getProgressPercent());
        m.put("totalCount", job.getTotalCount());
        m.put("processedCount", job.getProcessedCount());
        m.put("skippedCount", job.getSkippedCount());
        m.put("failedCount", job.getFailedCount());
        m.put("chainNodesProcessed", job.getChainNodesProcessed());
        m.put("cancelRequested", job.getCancelRequested());
        m.put("errorMessage", job.getErrorMessage());
        m.put("resultSummary", job.getResultSummary());
        m.put("updatedAt", job.getUpdatedAt());
        return m;
    }

    public void requestCancel(Long jobId) {
        AiAuditBatchJob job = jobRepository.findById(jobId).orElse(null);
        jobRepository.findById(jobId).ifPresent(j -> {
            j.setCancelRequested(true);
            jobRepository.save(j);
        });
        JobHitDefectAuditProgressReporter reporter = activeReporters.get(jobId);
        if (reporter != null) {
            reporter.requestCancel();
        }
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.BATCH_JOB_CANCELLED, AiAuditLogEventType.STATUS_CANCELLED)
                .operator(LogUtils.resolveUsername())
                .projectId(job != null ? job.getProjectId() : null)
                .jobId(jobId)
                .scene("defect_audit"));
    }

    public void subscribeProgress(Long jobId, SseEmitter emitter, AtomicBoolean cancelled) throws Exception {
        AiAuditBatchJob job = jobRepository.findById(jobId)
                .orElseThrow(() -> new IllegalArgumentException("job not found: " + jobId));

        if (job.getStatus() == AiAuditBatchJob.JobStatus.success
                || job.getStatus() == AiAuditBatchJob.JobStatus.failed
                || job.getStatus() == AiAuditBatchJob.JobStatus.cancelled) {
            Map<String, Object> snapshot = getJobStatus(jobId);
            emitter.send(SseEmitter.event().name("job_snapshot").data(snapshot));
            if (job.getResultSummary() != null) {
                emitter.send(SseEmitter.event().name("audit_done").data(JSON.parseObject(job.getResultSummary())));
            }
            emitter.complete();
            return;
        }

        JobHitDefectAuditProgressReporter jobReporter = activeReporters.get(jobId);
        if (jobReporter == null) {
            Map<String, Object> snapshot = getJobStatus(jobId);
            emitter.send(SseEmitter.event().name("job_snapshot").data(snapshot));
            Map<String, Object> err = new LinkedHashMap<String, Object>(
                    ErrorResponses.toHttpBody(ErrorCode.CONFLICT,
                            "任务未在运行，请轮询 GET /hit-defects/jobs/" + jobId, null));
            err.put("error", err.get("message"));
            emitter.send(SseEmitter.event().name("error").data(err));
            emitter.complete();
            return;
        }

        SseHitDefectAuditProgressReporter sseReporter =
                new SseHitDefectAuditProgressReporter(emitter, cancelled);
        jobReporter.addDelegate(sseReporter);

        // W3/TODO-168：终态闭锁 + 10s 兜底查库——取代 1.5s 自旋轮询。
        // 闭锁经终态 delegate 立即释放（onDone/onError 即时感知）；
        // 兜底查库防 reporter 丢失（如进程重启后 DB 已终态）造成的永久挂起。
        // 行为保持：客户端断开（cancelled）→ requestCancel。
        final java.util.concurrent.CountDownLatch terminalLatch = new java.util.concurrent.CountDownLatch(1);
        jobReporter.addDelegate(new HitDefectAuditProgressReporter() {
            @Override
            public void onStart(String sessionId, String scene) {
            }

            @Override
            public void onStats(int total, Map<String, Long> byType) {
            }

            @Override
            public void onProcessing(int defectCurrent, int defectTotal, Long defectId, String phase) {
            }

            @Override
            public void onStreamEvent(Long activeDefectId, String event, String thinking, String answer) {
            }

            @Override
            public void onStreamThinkingStart(Long activeDefectId) {
            }

            @Override
            public void onStreamMessageComplete(Long activeDefectId) {
            }

            @Override
            public void onPromptSent(Long activeDefectId, String prompt) {
            }

            @Override
            public void onSaved(HitDefectAuditSavedPayload payload) {
            }

            @Override
            public void onSkipped(HitDefectAuditIssuePayload payload) {
            }

            @Override
            public void onFailed(HitDefectAuditIssuePayload payload) {
            }

            @Override
            public void onDone(HitDefectAuditBatchResult result) {
                terminalLatch.countDown();
            }

            @Override
            public void onError(String message) {
                terminalLatch.countDown();
            }

            @Override
            public boolean isCancelled() {
                return false; // 被动观察者：不参与取消语义
            }
        });
        while (!cancelled.get()) {
            if (terminalLatch.await(10, java.util.concurrent.TimeUnit.SECONDS)) {
                break;
            }
            if (isTerminal(jobId)) {
                break;
            }
        }
        if (cancelled.get()) {
            requestCancel(jobId);
        }
    }

    private boolean isTerminal(Long jobId) {
        return jobRepository.findById(jobId)
                .map(j -> j.getStatus() == AiAuditBatchJob.JobStatus.success
                        || j.getStatus() == AiAuditBatchJob.JobStatus.failed
                        || j.getStatus() == AiAuditBatchJob.JobStatus.cancelled)
                .orElse(true);
    }
}
