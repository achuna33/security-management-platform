package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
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

    private final Long jobId;
    private final AiAuditBatchJobRepository jobRepository;
    private final AtomicBoolean cancelled;
    private final CopyOnWriteArrayList<HitDefectAuditProgressReporter> delegates = new CopyOnWriteArrayList<>();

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
        updateJob(j -> {
            if (defectTotal > 0) {
                int pct = Math.min(95, (int) Math.round((defectCurrent * 90.0) / defectTotal) + 5);
                j.setProgressPercent(pct);
            }
        });
        broadcast(r -> r.onProcessing(defectCurrent, defectTotal, defectId, phase));
    }

    @Override
    public void onPathProcessing(int defectCurrent, int defectTotal, Long defectId, String phase,
                                 Long pathId, Integer pathIndex, Integer pathCount, String pathKeyHash) {
        updateJob(j -> {
            if (defectTotal > 0) {
                int pct = Math.min(95, (int) Math.round((defectCurrent * 90.0) / defectTotal) + 5);
                j.setProgressPercent(pct);
            }
        });
        broadcast(r -> r.onPathProcessing(defectCurrent, defectTotal, defectId, phase,
                pathId, pathIndex, pathCount, pathKeyHash));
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
    public void onSaved(HitDefectAuditSavedPayload payload) {
        updateJob(j -> j.setProcessedCount(safe(j.getProcessedCount()) + 1));
        broadcast(r -> r.onSaved(payload));
    }

    @Override
    public void onAggregateSaved(HitDefectAuditSavedPayload payload) {
        broadcast(r -> r.onAggregateSaved(payload));
    }

    @Override
    public void onSkipped(HitDefectAuditIssuePayload payload) {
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
            } else {
                j.setStatus(AiAuditBatchJob.JobStatus.success);
            }
            j.setProgressPercent(100);
            j.setTotalCount(result.getTotal());
            j.setProcessedCount(result.getProcessed());
            j.setSkippedCount(result.getSkippedCount());
            j.setFailedCount(result.getFailedCount());
            j.setChainNodesProcessed(result.getChainNodesProcessed());
            j.setResultSummary(JSON.toJSONString(result));
        });
        broadcast(r -> r.onDone(result));
    }

    @Override
    public void onError(String message) {
        updateJob(j -> {
            j.setStatus(AiAuditBatchJob.JobStatus.failed);
            j.setErrorMessage(message);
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

    private void updateJob(java.util.function.Consumer<AiAuditBatchJob> updater) {
        jobRepository.findById(jobId).ifPresent(j -> {
            updater.accept(j);
            jobRepository.save(j);
        });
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
