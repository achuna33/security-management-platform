package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import lombok.extern.slf4j.Slf4j;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 批量任务进度：落库并广播到多个 SSE 订阅者。
 */
@Slf4j
public class JobHitDefectAuditProgressReporter implements HitDefectAuditProgressReporter {

    /** 摘要降级阈值：超过则丢 defects 明细再截断（MEDIUMTEXT 16MB 的防御性底线）。 */
    private static final int SUMMARY_SAFE_LIMIT = 1_000_000;

    private final Long jobId;
    private final AiAuditBatchJobRepository jobRepository;
    private final AtomicBoolean cancelled;
    private final CopyOnWriteArrayList<HitDefectAuditProgressReporter> delegates = new CopyOnWriteArrayList<>();
    /** §8.2c 三态计数（与巡检批表对齐）：onSaved 逐条累计，onDone 进 resultSummary。 */
    private final java.util.concurrent.atomic.AtomicInteger confirmedCount =
            new java.util.concurrent.atomic.AtomicInteger();
    private final java.util.concurrent.atomic.AtomicInteger reviewCount =
            new java.util.concurrent.atomic.AtomicInteger();
    private final java.util.concurrent.atomic.AtomicInteger falsePositiveCount =
            new java.util.concurrent.atomic.AtomicInteger();

    public JobHitDefectAuditProgressReporter(Long jobId,
                                             AiAuditBatchJobRepository jobRepository,
                                             AtomicBoolean cancelled) {
        this.jobId = jobId;
        this.jobRepository = jobRepository;
        this.cancelled = cancelled;
    }

    public void addDelegate(HitDefectAuditProgressReporter delegate) {
        if (delegate != null) {
            delegates.add(delegate);
        }
    }

    public void requestCancel() {
        if (cancelled != null) {
            cancelled.set(true);
        }
    }

    @Override
    public void onStart(String sessionId, String scene) {
        updateJob(j -> {
            j.setStatus(AiAuditBatchJob.JobStatus.running);
            j.setProgressPercent(0);
        });
        broadcast(r -> r.onStart(sessionId, scene));
    }

    @Override
    public void onStats(int total, Map<String, Long> byType) {
        updateJob(j -> {
            j.setTotalCount(total);
            if (total > 0) {
                j.setProgressPercent(5);
            }
        });
        broadcast(r -> r.onStats(total, byType));
    }

    @Override
    public void onStats(int total, Map<String, Long> byType, int defectTotal, int pathTotal) {
        updateJob(j -> {
            j.setTotalCount(pathTotal);
            if (pathTotal > 0) {
                j.setProgressPercent(5);
            }
        });
        broadcast(r -> r.onStats(total, byType, defectTotal, pathTotal));
    }

    @Override
    public void onProcessing(int defectCurrent, int defectTotal, Long defectId, String phase) {
        // 不写进度：defectCurrent 是派发序号（并发目标交错上报、补审轮沿用主轮原序号），
        // 按它覆写 progressPercent 会来回跳（进度回退）。百分比统一由 onCompleted 推进。
        broadcast(r -> r.onProcessing(defectCurrent, defectTotal, defectId, phase));
    }

    @Override
    public void onPathProcessing(int defectCurrent, int defectTotal, Long defectId, String phase,
                                 Long pathId, Integer pathIndex, Integer pathCount, String pathKeyHash) {
        broadcast(r -> r.onPathProcessing(defectCurrent, defectTotal, defectId, phase,
                pathId, pathIndex, pathCount, pathKeyHash));
    }

    @Override
    public void onCompleted(int completed, int total) {
        updateJob(j -> {
            int denom = total > 0 ? total : safe(j.getTotalCount());
            int pct = completedPercent(Math.min(completed, denom), denom);
            // 只增不减：同一批次内进度条不允许回退
            if (pct > safe(j.getProgressPercent())) {
                j.setProgressPercent(pct);
            }
        });
        broadcast(r -> r.onCompleted(completed, total));
    }

    @Override
    public void onStreamEvent(Long activeDefectId, String event, String thinking, String answer) {
        broadcast(r -> r.onStreamEvent(activeDefectId, event, thinking, answer));
    }

    @Override
    public void onStreamThinkingStart(Long activeDefectId) {
        broadcast(r -> r.onStreamThinkingStart(activeDefectId));
    }

    @Override
    public void onStreamMessageComplete(Long activeDefectId) {
        broadcast(r -> r.onStreamMessageComplete(activeDefectId));
    }

    @Override
    public void onPromptSent(Long activeDefectId, String prompt) {
        broadcast(r -> r.onPromptSent(activeDefectId, prompt));
    }

    @Override
    public void onToolEvent(Long defectId, int turn, String toolName, long durationMs,
                            boolean success, Map<String, Object> extras) {
        broadcast(r -> r.onToolEvent(defectId, turn, toolName, durationMs, success, extras));
    }

    @Override
    public void onSaved(HitDefectAuditSavedPayload payload) {
        updateJob(j -> j.setProcessedCount(safe(j.getProcessedCount()) + 1));
        countConclusion(payload != null ? payload.getAiAuditConclusion() : null);
        broadcast(r -> r.onSaved(payload));
    }

    /**
     * 三态分桶（与报告期 BatchReportModal.conclusionBucketOf 同口径）：
     * 「不是漏洞/误报」→ 误报；「人工复核」→ 复核；其余非空 → 确认。
     */
    private void countConclusion(String conclusion) {
        if (conclusion == null || conclusion.trim().isEmpty()) {
            return;
        }
        if (conclusion.contains("不是漏洞") || conclusion.contains("误报")) {
            falsePositiveCount.incrementAndGet();
        } else if (conclusion.contains("人工复核")) {
            reviewCount.incrementAndGet();
        } else {
            confirmedCount.incrementAndGet();
        }
    }

    @Override
    public void onAggregateSaved(HitDefectAuditSavedPayload payload) {
        broadcast(r -> r.onAggregateSaved(payload));
    }

    @Override
    public void onSkipped(HitDefectAuditIssuePayload payload) {
        // 2026-12 暂停续跑：熔断挂起行经 onSkipped 通道透传（SSE 时间线展示），但不计入
        // skipped 计数——未审计非跳过，计数守恒由 pausedCount 承载
        if (payload != null && "paused".equals(payload.getStatus())) {
            broadcast(r -> r.onSkipped(payload));
            return;
        }
        updateJob(j -> j.setSkippedCount(safe(j.getSkippedCount()) + 1));
        broadcast(r -> r.onSkipped(payload));
    }

    @Override
    public void onFailed(HitDefectAuditIssuePayload payload) {
        updateJob(j -> j.setFailedCount(safe(j.getFailedCount()) + 1));
        broadcast(r -> r.onFailed(payload));
    }

    @Override
    public void onDone(HitDefectAuditBatchResult result) {
        updateJob(j -> {
            if ("cancelled".equals(result.getStatus())) {
                j.setStatus(AiAuditBatchJob.JobStatus.cancelled);
            } else if ("failed".equals(result.getStatus())) {
                // INV-1 守门失败等非异常收尾：计数/进度对齐终态，状态 failed
                // （errorMessage 由随后的 onError 落库，此处不覆写）
                j.setStatus(AiAuditBatchJob.JobStatus.failed);
            } else if ("paused".equals(result.getStatus())) {
                // 2026-12 暂停续跑：熔断挂起收批——可续跑终态，进度停在断点（不置 100），
                // pausedDefectIds/budget 明细经 resultSummary 持久化供续跑解析
                j.setStatus(AiAuditBatchJob.JobStatus.paused);
            } else {
                j.setStatus(AiAuditBatchJob.JobStatus.success);
            }
            if (!"paused".equals(result.getStatus())) {
                j.setProgressPercent(100);
            }
            j.setTotalCount(result.getTotal());
            j.setProcessedCount(result.getProcessed());
            j.setSkippedCount(result.getSkippedCount());
            j.setFailedCount(result.getFailedCount());
            j.setChainNodesProcessed(result.getChainNodesProcessed());
            j.setResultSummary(safeSummaryJson(result));
        });
        broadcast(r -> r.onDone(result));
    }
    @Override
    public void onError(String message) {
        updateJob(j -> {
            j.setStatus(AiAuditBatchJob.JobStatus.failed);
            j.setErrorMessage(truncateForText(message));
        });
        broadcast(r -> r.onError(message));
    }

    @Override
    public boolean isCancelled() {
        if (cancelled != null && cancelled.get()) {
            return true;
        }
        return jobRepository.findById(jobId)
                .map(j -> Boolean.TRUE.equals(j.getCancelRequested()))
                .orElse(false);
    }

    /**
     * 完成数口径百分比：onStats 后 5% 起步，按 已完成/总量 线性推进，95% 封顶——
     * 100% 只由 onDone 终态写入（paused 收批停在断点）。
     */
    static int completedPercent(int completed, int total) {
        if (total <= 0) {
            return 0;
        }
        return (int) Math.min(95, Math.round(completed * 90.0 / total) + 5);
    }

    /**
     * 串行化任务行的读-改-写：并发工作线程各自 findById→改→save 整行覆盖，计数会丢更新、
     * 旧值会把新进度盖回去。按 reporter 实例加锁（事件量远小于流式帧，开销可忽略）。
     */
    private synchronized void updateJob(java.util.function.Consumer<AiAuditBatchJob> updater) {
        jobRepository.findById(jobId).ifPresent(j -> {
            updater.accept(j);
            jobRepository.save(j);
        });
    }

    /**
     * 摘要序列化的降级底线：超长时先丢 defects 明细（计数与状态保真），仍超长再截断——
     * 收尾留痕不得因摘要写库失败而把"全部完成"的批次标成 failed。
     * §8.2c：附加三态计数（confirmed/review/falsePositiveCount）——页面级双轨摘要带
     * 不必等报告期现算（原口径只在 BatchAuditReportService.buildHeader 逐条扫结论）。
     */
    private String safeSummaryJson(HitDefectAuditBatchResult result) {
        JSONObject json = JSON.parseObject(JSON.toJSONString(result));
        json.put("confirmedCount", confirmedCount.get());
        json.put("reviewCount", reviewCount.get());
        json.put("falsePositiveCount", falsePositiveCount.get());
        String withCounts = json.toJSONString();
        if (withCounts.length() <= SUMMARY_SAFE_LIMIT) {
            return withCounts;
        }
        String slimJson = JSON.toJSONString(HitDefectAuditBatchResult.builder()
                .sessionId(result.getSessionId())
                .total(result.getTotal())
                .processed(result.getProcessed())
                .skippedCount(result.getSkippedCount())
                .failedCount(result.getFailedCount())
                .pausedCount(result.getPausedCount())
                .pausedDefectIds(result.getPausedDefectIds())
                .budgetMaxTokens(result.getBudgetMaxTokens())
                .budgetUsedTokens(result.getBudgetUsedTokens())
                .chainNodesProcessed(result.getChainNodesProcessed())
                .reauditRounds(result.getReauditRounds())
                .rateLimitRecovered(result.getRateLimitRecovered())
                .streamErrorRecovered(result.getStreamErrorRecovered())
                .status(result.getStatus())
                .reason(result.getReason())
                .build());
        JSONObject slim = JSON.parseObject(slimJson);
        slim.put("confirmedCount", confirmedCount.get());
        slim.put("reviewCount", reviewCount.get());
        slim.put("falsePositiveCount", falsePositiveCount.get());
        slim.put("defectsDropped", true);
        slimJson = slim.toJSONString();
        return slimJson.length() <= SUMMARY_SAFE_LIMIT
                ? slimJson
                : slimJson.substring(0, SUMMARY_SAFE_LIMIT) + "…(truncated)";
    }

    /** TEXT 列（64KB）utf8mb4 最坏 4 字节/字符的绝对安全截断。 */
    private static String truncateForText(String value) {
        if (value == null || value.length() <= 15_000) {
            return value;
        }
        return value.substring(0, 15_000) + "…(truncated)";
    }

    private static int safe(Integer v) {
        return v == null ? 0 : v;
    }

    private void broadcast(java.util.function.Consumer<HitDefectAuditProgressReporter> action) {
        for (HitDefectAuditProgressReporter r : delegates) {
            try {
                action.accept(r);
            } catch (Exception e) {
                log.warn("progress delegate failed: {}", e.getMessage());
            }
        }
    }
}
