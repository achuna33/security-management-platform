package com.codeaudit.javaanalysisworker.service;

import com.codeaudit.javaanalysisworker.analysis.AnalysisCancelledException;
import com.codeaudit.javaanalysisworker.analysis.CancellationSignal;
import com.codeaudit.javaanalysisworker.analysis.JavaDeepAnalyzer;
import com.codeaudit.javaanalysisworker.common.WorkerErrorCode;
import com.codeaudit.javaanalysisworker.common.WorkerHttpException;
import com.codeaudit.javaanalysisworker.dto.AnalysisHandle;
import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import com.codeaudit.javaanalysisworker.dto.AnalysisState;
import com.codeaudit.javaanalysisworker.dto.AnalysisStatus;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.task.TaskRejectedException;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;

@Service
public class AnalysisRunStore {

    private final Map<String, AnalysisResult> completedResults = new ConcurrentHashMap<String, AnalysisResult>();
    private final Map<String, AnalysisStatus> statuses = new ConcurrentHashMap<String, AnalysisStatus>();
    private final Map<String, Future<?>> futures = new ConcurrentHashMap<String, Future<?>>();
    private final Map<String, AtomicBoolean> cancellationFlags = new ConcurrentHashMap<String, AtomicBoolean>();
    /** worker 日志通道：每 run 环形缓冲（与 status 同生命周期，单 run 有界）。 */
    private final Map<String, RunLogBuffer> runLogs = new ConcurrentHashMap<String, RunLogBuffer>();
    private final JavaDeepAnalyzer javaDeepAnalyzer;
    private final ThreadPoolTaskExecutor analysisWorkerExecutor;

    public AnalysisRunStore(JavaDeepAnalyzer javaDeepAnalyzer,
                            @Qualifier("analysisWorkerExecutor") ThreadPoolTaskExecutor analysisWorkerExecutor) {
        this.javaDeepAnalyzer = javaDeepAnalyzer;
        this.analysisWorkerExecutor = analysisWorkerExecutor;
    }

    public void appendLog(String analysisRunId, String line) {
        runLogs.computeIfAbsent(analysisRunId, key -> new RunLogBuffer()).append(line);
    }

    /** @return 日志缓冲（run 不存在返回 null）。 */
    public RunLogBuffer runLog(String analysisRunId) {
        return runLogs.get(analysisRunId);
    }

    public AnalysisHandle submit(AnalysisRequest request) {
        String analysisRunId = StringUtils.hasText(request.getAnalysisRunId())
                ? request.getAnalysisRunId()
                : java.util.UUID.randomUUID().toString();
        int enabledRuleCount = countRulePackRules(request.getAnalyzerOptions());
        final AtomicBoolean cancellationFlag = new AtomicBoolean(false);
        cancellationFlags.put(analysisRunId, cancellationFlag);
        AnalysisStatus status = AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(request.getEngine())
                .requestedEngine(request.getEngine())
                .effectiveEngine(request.getEngine())
                .state(AnalysisState.QUEUED)
                .progressPercent(5)
                .stage("QUEUED")
                .message("worker queued, rules=" + enabledRuleCount)
                .submittedAt(now())
                .queueDepth(queueDepth())
                .activeCount(activeCount())
                .build();
        statuses.put(analysisRunId, status);
        appendLog(analysisRunId, "运行已受理 制品=" + request.getArtifactPath()
                + " 规则数=" + enabledRuleCount + " 队列深度=" + queueDepth());
        try {
            request.setAnalysisRunId(analysisRunId);
            Future<?> future = analysisWorkerExecutor.submit(new Runnable() {
                @Override
                public void run() {
                    runAnalysis(request, cancellationFlag);
                }
            });
            futures.put(analysisRunId, future);
            return AnalysisHandle.of(analysisRunId, request.getEngine(), AnalysisState.QUEUED,
                    request.getEngine(), request.getEngine(), null);
        } catch (TaskRejectedException e) {
            statuses.put(analysisRunId, AnalysisStatus.builder()
                    .analysisRunId(analysisRunId)
                    .engine(request.getEngine())
                    .requestedEngine(request.getEngine())
                    .effectiveEngine(request.getEngine())
                    .state(AnalysisState.FAILED)
                    .progressPercent(100)
                    .stage("FAILED")
                    .message("worker queue full")
                    .degradedReason(e.getMessage())
                    .submittedAt(status.getSubmittedAt())
                    .completedAt(now())
                    .queueDepth(queueDepth())
                    .activeCount(activeCount())
                    .build());
            cancellationFlags.remove(analysisRunId);
            throw new WorkerHttpException(WorkerErrorCode.SCAN_RESOURCE_BUSY, "JAVA_DEEP worker queue full");
        }
    }

    private void runAnalysis(AnalysisRequest request, AtomicBoolean cancellationFlag) {
        String analysisRunId = request.getAnalysisRunId();
        AnalysisStatus current = statuses.get(analysisRunId);
        if (isCancelled(cancellationFlag, analysisRunId)) {
            markCancelled(request, current);
            return;
        }
        String submittedAt = current != null ? current.getSubmittedAt() : now();
        String startedAt = now();
        appendLog(analysisRunId, "开始分析");
        statuses.put(analysisRunId, AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(request.getEngine())
                .requestedEngine(request.getEngine())
                .effectiveEngine(request.getEngine())
                .state(AnalysisState.RUNNING)
                .progressPercent(20)
                .stage("ANALYZING")
                .message("worker analyzing")
                .submittedAt(submittedAt)
                .startedAt(startedAt)
                .queueDepth(queueDepth())
                .activeCount(activeCount())
                .build());
        try {
            AnalysisResult result = javaDeepAnalyzer.analyze(request, new CancellationSignal() {
                @Override
                public boolean isCancelled() {
                    return AnalysisRunStore.this.isCancelled(cancellationFlag, analysisRunId);
                }
            });
            if (isCancelled(cancellationFlag, analysisRunId)) {
                markCancelled(request, statuses.get(analysisRunId));
                return;
            }
            completedResults.put(analysisRunId, result);
            String effectiveEngine = defaultText(result.getEffectiveEngine(),
                    defaultText(result.getEngine(), request.getEngine()));
            statuses.put(analysisRunId, AnalysisStatus.builder()
                    .analysisRunId(analysisRunId)
                    .engine(effectiveEngine)
                    .requestedEngine(defaultText(result.getRequestedEngine(), request.getEngine()))
                    .effectiveEngine(effectiveEngine)
                    .state(AnalysisState.COMPLETED)
                    .progressPercent(100)
                    .stage("COMPLETED")
                    .degradedReason(result.getDegradedReason())
                    .submittedAt(submittedAt)
                    .startedAt(startedAt)
                    .completedAt(now())
                    .queueDepth(queueDepth())
                    .activeCount(activeCount())
                    .build());
            appendLog(analysisRunId, "分析完成");
        } catch (AnalysisCancelledException e) {
            appendLog(analysisRunId, "分析已取消");
            markCancelled(request, statuses.get(analysisRunId));
        } catch (Exception e) {
            appendLog(analysisRunId, "分析失败：" + e.getMessage());
            AnalysisStatus latest = statuses.get(analysisRunId);
            statuses.put(analysisRunId, AnalysisStatus.builder()
                    .analysisRunId(analysisRunId)
                    .engine(request.getEngine())
                    .requestedEngine(request.getEngine())
                    .effectiveEngine(request.getEngine())
                    .state(AnalysisState.FAILED)
                    .progressPercent(100)
                    .stage("FAILED")
                    .message(e.getMessage())
                    .degradedReason(e.getMessage())
                    .submittedAt(latest != null ? latest.getSubmittedAt() : submittedAt)
                    .startedAt(latest != null ? latest.getStartedAt() : startedAt)
                    .completedAt(now())
                    .queueDepth(queueDepth())
                    .activeCount(activeCount())
                    .build());
        } finally {
            futures.remove(analysisRunId);
            cancellationFlags.remove(analysisRunId);
        }
    }

    public AnalysisStatus status(String analysisRunId) {
        AnalysisStatus status = statuses.get(analysisRunId);
        if (status != null) {
            return status;
        }
        return AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(null)
                .requestedEngine(null)
                .effectiveEngine(null)
                .state(AnalysisState.QUEUED)
                .progressPercent(0)
                .stage("QUEUED")
                .build();
    }

    public AnalysisResult result(String analysisRunId) {
        return completedResults.get(analysisRunId);
    }

    public void cancel(String analysisRunId) {
        appendLog(analysisRunId, "收到取消请求");
        AtomicBoolean cancellationFlag = cancellationFlags.get(analysisRunId);
        if (cancellationFlag != null) {
            cancellationFlag.set(true);
        }
        Future<?> future = futures.remove(analysisRunId);
        if (future != null) {
            future.cancel(true);
        }
        AnalysisStatus current = statuses.get(analysisRunId);
        statuses.put(analysisRunId, AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(current != null ? current.getEngine() : null)
                .requestedEngine(current != null ? current.getRequestedEngine() : null)
                .effectiveEngine(current != null ? current.getEffectiveEngine() : null)
                .state(AnalysisState.CANCELLED)
                .progressPercent(current != null ? current.getProgressPercent() : 0)
                .stage("CANCELLED")
                .message("worker cancellation requested")
                .degradedReason(current != null ? current.getDegradedReason() : null)
                .submittedAt(current != null ? current.getSubmittedAt() : null)
                .startedAt(current != null ? current.getStartedAt() : null)
                .completedAt(now())
                .queueDepth(queueDepth())
                .activeCount(activeCount())
                .build());
        completedResults.remove(analysisRunId);
    }

    private void markCancelled(AnalysisRequest request, AnalysisStatus previous) {
        String analysisRunId = request.getAnalysisRunId();
        statuses.put(analysisRunId, AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(request.getEngine())
                .requestedEngine(request.getEngine())
                .effectiveEngine(request.getEngine())
                .state(AnalysisState.CANCELLED)
                .progressPercent(previous != null ? previous.getProgressPercent() : 0)
                .stage("CANCELLED")
                .message("worker cancelled")
                .degradedReason(previous != null ? previous.getDegradedReason() : null)
                .submittedAt(previous != null ? previous.getSubmittedAt() : null)
                .startedAt(previous != null ? previous.getStartedAt() : null)
                .completedAt(now())
                .queueDepth(queueDepth())
                .activeCount(activeCount())
                .build());
        completedResults.remove(analysisRunId);
    }

    private boolean isCancelled(AtomicBoolean cancellationFlag, String analysisRunId) {
        if (Thread.currentThread().isInterrupted()) {
            return true;
        }
        if (cancellationFlag != null && cancellationFlag.get()) {
            return true;
        }
        AnalysisStatus status = statuses.get(analysisRunId);
        return status != null && status.getState() == AnalysisState.CANCELLED;
    }

    private int countRulePackRules(Map<String, Object> analyzerOptions) {
        if (analyzerOptions == null) {
            return 0;
        }
        Object rulePack = analyzerOptions.get("rulePack");
        if (!(rulePack instanceof Map)) {
            return 0;
        }
        Object rules = ((Map<?, ?>) rulePack).get("rules");
        if (rules instanceof List) {
            return ((List<?>) rules).size();
        }
        return 0;
    }

    private String now() {
        return java.time.Instant.now().toString();
    }

    public int snapshotActiveCount() {
        return activeCount();
    }

    public int snapshotQueueDepth() {
        return queueDepth();
    }

    public int snapshotMaxConcurrency() {
        return analysisWorkerExecutor.getMaxPoolSize();
    }

    private int activeCount() {
        return analysisWorkerExecutor.getActiveCount();
    }

    private int queueDepth() {
        try {
            return analysisWorkerExecutor.getThreadPoolExecutor().getQueue().size();
        } catch (IllegalStateException e) {
            return 0;
        }
    }

    private String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
