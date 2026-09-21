package com.codeaudit.aiauditworker.service;

import com.codeaudit.aiauditworker.model.AiAuditRunHandle;
import com.codeaudit.aiauditworker.model.AiAuditRunRequest;
import com.codeaudit.aiauditworker.model.AiAuditRunResult;
import com.codeaudit.aiauditworker.model.AiAuditRunStatus;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.stereotype.Service;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * run store（复用 java-analysis-worker / verifier 的骨架语义，方案 S4-4a）：
 * 有界线程池（并发槽/队列可配）+ 终态 TTL + 容量上限 + 取消传播。
 */
@Service
public class AiAuditRunStore {

    private static final Logger log = LoggerFactory.getLogger(AiAuditRunStore.class);

    private final Map<String, AiAuditRunStatus> statuses = new ConcurrentHashMap<>();
    private final Map<String, AiAuditRunResult> results = new ConcurrentHashMap<>();
    private final Map<String, Future<?>> futures = new ConcurrentHashMap<>();
    private final Map<String, AtomicBoolean> cancellationFlags = new ConcurrentHashMap<>();
    private final Map<String, Long> terminalAt = new ConcurrentHashMap<>();
    /** worker 日志通道：每 run 环形缓冲（随 removeRun 一并清理）。 */
    private final Map<String, RunLogBuffer> runLogs = new ConcurrentHashMap<>();

    private final AiAuditCliExecutor cliExecutor;
    private final ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
    private final long resultTtlSeconds;
    private final int maxCompletedRuns;
    private final ScheduledExecutorService reaper = Executors.newSingleThreadScheduledExecutor(runnable -> {
        Thread thread = new Thread(runnable, "ai-audit-run-reaper");
        thread.setDaemon(true);
        return thread;
    });

    public AiAuditRunStore(
            AiAuditCliExecutor cliExecutor,
            @Value("${ai-audit-worker.async-core-pool-size:1}") int corePoolSize,
            @Value("${ai-audit-worker.async-max-pool-size:2}") int maxPoolSize,
            @Value("${ai-audit-worker.async-queue-capacity:16}") int queueCapacity,
            @Value("${ai-audit-worker.result-ttl-seconds:1800}") long resultTtlSeconds,
            @Value("${ai-audit-worker.max-completed-runs:200}") int maxCompletedRuns) {
        this.cliExecutor = cliExecutor;
        this.resultTtlSeconds = Math.max(60L, Math.min(resultTtlSeconds, 86400L));
        this.maxCompletedRuns = Math.max(2, Math.min(maxCompletedRuns, 1000));
        executor.setCorePoolSize(Math.max(1, corePoolSize));
        executor.setMaxPoolSize(Math.max(Math.max(1, corePoolSize), maxPoolSize));
        executor.setQueueCapacity(Math.max(1, queueCapacity));
        executor.setThreadNamePrefix("ai-audit-worker-");
        executor.initialize();
    }

    @PostConstruct
    void startReaper() {
        reaper.scheduleWithFixedDelay(this::evictExpired, 30L, 30L, TimeUnit.SECONDS);
    }

    public void appendLog(String runId, String line) {
        runLogs.computeIfAbsent(runId, key -> new RunLogBuffer()).append(line);
    }

    /** @return 日志缓冲（run 不存在返回 null）。 */
    public RunLogBuffer runLog(String runId) {
        return runLogs.get(runId);
    }

    public synchronized AiAuditRunHandle submit(AiAuditRunRequest request) {
        String runId = request.analysisRunId();
        if (statuses.containsKey(runId)) {
            throw new com.codeaudit.aiauditworker.common.WorkerHttpException(
                    com.codeaudit.aiauditworker.common.WorkerErrorCode.CONFLICT,
                    "ai-audit run already exists: " + runId);
        }
        AtomicBoolean cancellation = new AtomicBoolean(false);
        cancellationFlags.put(runId, cancellation);
        statuses.put(runId, status(runId, "QUEUED", 0, "QUEUED", "queued", now(), null, null));
        appendLog(runId, "运行已受理 队列=" + executor.getThreadPoolExecutor().getQueue().size());
        try {
            Future<?> future = executor.submit(() -> runCli(runId, request, cancellation));
            futures.put(runId, future);
        } catch (org.springframework.core.task.TaskRejectedException rejected) {
            cancellationFlags.remove(runId);
            statuses.remove(runId);
            throw new com.codeaudit.aiauditworker.common.WorkerHttpException(
                    com.codeaudit.aiauditworker.common.WorkerErrorCode.SCAN_RESOURCE_BUSY,
                    "ai-audit worker queue full: " + runId);
        }
        return new AiAuditRunHandle(runId, "QUEUED");
    }

    public AiAuditRunStatus status(String runId) {
        AiAuditRunStatus current = statuses.get(runId);
        return current != null ? current
                : status(runId, "QUEUED", 0, "QUEUED", null, null, null, null);
    }

    public AiAuditRunResult result(String runId) {
        return results.get(runId);
    }

    public synchronized void cancel(String runId) {
        appendLog(runId, "收到取消请求");
        AtomicBoolean cancellation = cancellationFlags.remove(runId);
        if (cancellation == null) {
            return;
        }
        cancellation.set(true);
        AiAuditRunStatus current = statuses.get(runId);
        publishResult(runId, current, new AiAuditRunResult(runId, "CANCELLED", null,
                "", null, false, 0, AiAuditRunResult.ANALYZER_VERSION));
        Future<?> future = futures.remove(runId);
        if (future != null) {
            future.cancel(true);
            // FutureTask.cancel does not remove a queued task from the executor.
            // Release its bounded queue slot without waiting for a running CLI.
            if (future instanceof Runnable) {
                executor.getThreadPoolExecutor().remove((Runnable) future);
            }
        }
    }

    private void runCli(String runId, AiAuditRunRequest request, AtomicBoolean cancellation) {
        synchronized (this) {
            if (cancellationFlags.get(runId) != cancellation) {
                return;
            }
            AiAuditRunStatus current = statuses.get(runId);
            statuses.put(runId, status(runId, "RUNNING", 20, "CLI", "cli executing",
                    current.submittedAt(), now(), null));
        }
        appendLog(runId, "CLI 开始执行");
        AiAuditRunResult result;
        try {
            if (cancellation.get()) {
                return;
            }
            result = cliExecutor.execute(request);
        } catch (RuntimeException failure) {
            log.warn("ai-audit run failed runId={}", runId, failure);
            result = new AiAuditRunResult(runId, "FAILED", null, "cli execution failed", null, false, 0,
                    AiAuditRunResult.ANALYZER_VERSION);
        }
        synchronized (this) {
            // Cancellation has already published a terminal result. The same ID
            // may even have been evicted/reused while the old CLI was stopping.
            if (cancellationFlags.get(runId) != cancellation) {
                return;
            }
            publishResult(runId, statuses.get(runId), result);
            futures.remove(runId);
            cancellationFlags.remove(runId);
        }
    }

    private void publishResult(String runId, AiAuditRunStatus current, AiAuditRunResult result) {
        results.put(runId, result);
        statuses.put(runId, status(runId, result.state(), 100, result.state(),
                result.state().equals("COMPLETED") ? "cli completed" : safeMessage(result),
                current.submittedAt(), current.startedAt(), now()));
        appendLog(runId, "CLI " + stateInChinese(result.state())
                + (result.timedOut() ? "（超时）" : "")
                + (result.stdout() != null && !result.stdout().isEmpty()
                        ? " 输出尾部：" + truncateForLog(result.stdout(), 2000) : ""));
        terminalAt.put(runId, System.currentTimeMillis());
    }

    private static String stateInChinese(String state) {
        if (state == null) {
            return "未知状态";
        }
        switch (state) {
            case "COMPLETED":
                return "完成";
            case "FAILED":
                return "失败";
            case "CANCELLED":
                return "已取消";
            case "TIMEOUT":
                return "超时";
            default:
                return state;
        }
    }

    private static String truncateForLog(String text, int max) {
        String normalized = text.replaceAll("\\s+", " ").trim();
        return normalized.length() <= max ? normalized : normalized.substring(normalized.length() - max);
    }

    private static String safeMessage(AiAuditRunResult result) {
        if (result.timedOut()) {
            return "cli timeout";
        }
        return result.stdout() != null && !result.stdout().isEmpty() ? result.stdout() : result.state();
    }

    synchronized void evictExpired() {
        try {
            long now = System.currentTimeMillis();
            for (Map.Entry<String, Long> entry : terminalAt.entrySet()) {
                if (now - entry.getValue() > resultTtlSeconds * 1000L) {
                    removeRun(entry.getKey());
                }
            }
            List<Map.Entry<String, Long>> terminal = new ArrayList<>(terminalAt.entrySet());
            if (terminal.size() > maxCompletedRuns) {
                terminal.sort(Comparator.comparing(Map.Entry::getValue));
                for (int i = 0; i < terminal.size() - maxCompletedRuns; i++) {
                    removeRun(terminal.get(i).getKey());
                }
            }
        } catch (Exception error) {
            log.debug("ai-audit run 清理异常: {}", error.getMessage());
        }
    }

    private void removeRun(String runId) {
        terminalAt.remove(runId);
        results.remove(runId);
        statuses.remove(runId);
        futures.remove(runId);
        cancellationFlags.remove(runId);
        runLogs.remove(runId);
    }

    private static AiAuditRunStatus status(String runId, String state, int progressPercent,
                                           String stage, String message, String submittedAt,
                                           String startedAt, String completedAt) {
        return new AiAuditRunStatus(runId, state, progressPercent, stage, message,
                submittedAt, startedAt, completedAt);
    }

    private static String now() {
        return OffsetDateTime.now().toString();
    }

    public int snapshotActiveCount() {
        return executor.getActiveCount();
    }

    public int snapshotQueueDepth() {
        try {
            return executor.getThreadPoolExecutor().getQueue().size();
        } catch (IllegalStateException e) {
            return 0;
        }
    }

    public int snapshotMaxConcurrency() {
        return executor.getMaxPoolSize();
    }

    @PreDestroy
    public void shutdown() {
        reaper.shutdownNow();
        executor.shutdown();
    }
}
