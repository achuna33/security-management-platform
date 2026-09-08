package com.codeaudit.verifier.service;

import com.codeaudit.verifier.model.VerificationHandle;
import com.codeaudit.verifier.model.VerificationRunStatus;
import com.codeaudit.verifier.model.VerifyRequest;
import com.codeaudit.verifier.model.VerifyResult;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.stereotype.Service;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.util.Comparator;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;

@Service
public class VerificationRunStore {

    private final Map<String, VerifyResult> completedResults = new ConcurrentHashMap<String, VerifyResult>();
    private final Map<String, VerificationRunStatus> statuses = new ConcurrentHashMap<String, VerificationRunStatus>();
    private final Map<String, Future<?>> futures = new ConcurrentHashMap<String, Future<?>>();
    private final Map<String, AtomicBoolean> cancellationFlags = new ConcurrentHashMap<String, AtomicBoolean>();
    private final Map<String, Path> workspaces = new ConcurrentHashMap<String, Path>();
    /** 终态时间戳（TTL 清理依据，本方案 S3-6：终态记录不得无界累积） */
    private final Map<String, Long> terminalAt = new ConcurrentHashMap<String, Long>();
    private final VerificationExecutor verificationExecutor;
    private final ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
    private final long resultTtlSeconds;
    private final int maxCompletedRuns;
    private final ScheduledExecutorService reaper = Executors.newSingleThreadScheduledExecutor(runnable -> {
        Thread thread = new Thread(runnable, "verifier-run-reaper");
        thread.setDaemon(true);
        return thread;
    });

    public VerificationRunStore(VerificationExecutor verificationExecutor) {
        this(verificationExecutor, 1, 2, 32, 1800, 200);
    }

    @Autowired
    public VerificationRunStore(VerificationExecutor verificationExecutor,
                                @Value("${security-agent-verifier.async-core-pool-size:1}") int corePoolSize,
                                @Value("${security-agent-verifier.async-max-pool-size:2}") int maxPoolSize,
                                @Value("${security-agent-verifier.async-queue-capacity:32}") int queueCapacity,
                                @Value("${security-agent-verifier.result-ttl-seconds:1800}") long resultTtlSeconds,
                                @Value("${security-agent-verifier.max-completed-runs:200}") int maxCompletedRuns) {
        this.verificationExecutor = verificationExecutor;
        this.resultTtlSeconds = Math.max(60L, Math.min(resultTtlSeconds, 86400L));
        this.maxCompletedRuns = Math.max(2, Math.min(maxCompletedRuns, 1000));
        executor.setCorePoolSize(Math.max(1, corePoolSize));
        executor.setMaxPoolSize(Math.max(Math.max(1, corePoolSize), maxPoolSize));
        executor.setQueueCapacity(Math.max(1, queueCapacity));
        executor.setThreadNamePrefix("security-agent-verifier-");
        executor.initialize();
    }

    @PostConstruct
    void startReaper() {
        reaper.scheduleWithFixedDelay(this::evictExpired, 30L, 30L, TimeUnit.SECONDS);
    }

    public VerificationHandle submit(VerifyRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("verify request is required");
        }
        String runId = UUID.randomUUID().toString();
        final AtomicBoolean cancellation = new AtomicBoolean(false);
        cancellationFlags.put(runId, cancellation);
        Path workspace = createWorkspace(runId);
        workspaces.put(runId, workspace);
        String submittedAt = now();
        statuses.put(runId, status(runId, "QUEUED", 5, "QUEUED",
                "worker queued", submittedAt, null, null, workspace));
        Future<?> future = executor.submit(new Runnable() {
            @Override
            public void run() {
                runVerification(runId, request, cancellation, workspace);
            }
        });
        futures.put(runId, future);
        return new VerificationHandle(runId, "QUEUED", request.getCandidate() != null
                ? request.getCandidate().getRuleKey() : null);
    }

    public VerificationRunStatus status(String runId) {
        VerificationRunStatus current = statuses.get(runId);
        if (current != null) {
            return current;
        }
        return status(runId, "QUEUED", 0, "QUEUED", null, null, null, null, null);
    }

    /**
     * 批量验证（本方案 S3-1）：候选分发到既有有界线程池（core/max/queue 同 /runs 配置），
     * results 与 candidates 下标对齐；单候选异常/超时/被拒 不拖垮整批（隔离为 INCONCLUSIVE）。
     * 收集按完成序（CompletionService）：队首慢候选不再阻塞后续已完成结果的归集。
     */
    public com.codeaudit.verifier.model.VerifyBatchResponse verifyBatch(
            com.codeaudit.verifier.model.VerifyBatchRequest batch) {
        java.util.List<com.codeaudit.verifier.model.CandidateDto> candidates =
                batch != null ? batch.getCandidates() : null;
        java.util.List<com.codeaudit.verifier.model.VerifyResult> results =
                new java.util.ArrayList<>();
        if (candidates == null || candidates.isEmpty()) {
            return new com.codeaudit.verifier.model.VerifyBatchResponse(results);
        }
        int size = candidates.size();
        com.codeaudit.verifier.model.VerifyResult[] slots =
                new com.codeaudit.verifier.model.VerifyResult[size];
        java.util.concurrent.ExecutorCompletionService<
                java.util.Map.Entry<Integer, com.codeaudit.verifier.model.VerifyResult>> completion =
                new java.util.concurrent.ExecutorCompletionService<>(executor);
        java.util.List<Future<?>> submittedFutures = new java.util.ArrayList<>();
        int submitted = 0;
        for (int i = 0; i < size; i++) {
            final int index = i;
            com.codeaudit.verifier.model.CandidateDto candidate = candidates.get(i);
            try {
                submittedFutures.add(completion.submit(() -> new java.util.AbstractMap.SimpleImmutableEntry<>(
                        Integer.valueOf(index), verifyBatchCandidate(batch, candidate))));
                submitted++;
            } catch (org.springframework.core.task.TaskRejectedException rejected) {
                slots[index] = batchIsolatedFailure(candidate, "BATCH_QUEUE_FULL",
                        "批量验证队列已满，该候选被拒绝");
            }
        }
        // 同批统一截止（等价于原逐候选 15min 上限，但不按提交顺序阻塞）
        long deadline = System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(15);
        String unfinishedCode = "BATCH_CANDIDATE_TIMEOUT";
        String unfinishedReason = "单候选验证超时";
        int collected = 0;
        while (collected < submitted) {
            long remaining = deadline - System.currentTimeMillis();
            if (remaining <= 0) {
                break;
            }
            try {
                Future<java.util.Map.Entry<Integer, com.codeaudit.verifier.model.VerifyResult>> done =
                        completion.poll(remaining, TimeUnit.MILLISECONDS);
                if (done == null) {
                    break;
                }
                java.util.Map.Entry<Integer, com.codeaudit.verifier.model.VerifyResult> entry = done.get();
                slots[entry.getKey().intValue()] = entry.getValue();
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                unfinishedCode = "BATCH_INTERRUPTED";
                unfinishedReason = "批量验证被中断";
                break;
            } catch (java.util.concurrent.ExecutionException execution) {
                // verifyBatchCandidate 内部已全量兜底，理论不可达；防御性记录后继续
                Throwable cause = execution.getCause() != null ? execution.getCause() : execution;
                org.slf4j.LoggerFactory.getLogger(VerificationRunStore.class)
                        .warn("批量验证候选任务异常逃逸: {}", cause.getMessage());
            }
            collected++;
        }
        if (collected < submitted) {
            for (Future<?> pending : submittedFutures) {
                pending.cancel(true);
            }
        }
        for (int i = 0; i < size; i++) {
            results.add(slots[i] != null ? slots[i]
                    : batchIsolatedFailure(candidates.get(i), unfinishedCode, unfinishedReason));
        }
        return new com.codeaudit.verifier.model.VerifyBatchResponse(results);
    }

    private com.codeaudit.verifier.model.VerifyResult verifyBatchCandidate(
            com.codeaudit.verifier.model.VerifyBatchRequest batch,
            com.codeaudit.verifier.model.CandidateDto candidate) {
        Path workspace = createWorkspace("batch-" + UUID.randomUUID());
        try {
            com.codeaudit.verifier.model.VerifyRequest single =
                    new com.codeaudit.verifier.model.VerifyRequest();
            single.setProjectId(batch.getProjectId());
            single.setRunId(batch.getRunId());
            single.setAuditTaskId(batch.getAuditTaskId());
            single.setArtifactPath(batch.getArtifactPath());
            single.setArtifactSha256(batch.getArtifactSha256());
            single.setCandidate(candidate);
            return verificationExecutor.verifyInWorkspace(single, workspace);
        } catch (Exception error) {
            return batchIsolatedFailure(candidate, "VERIFY_EXCEPTION",
                    error.getMessage() != null ? error.getMessage() : error.getClass().getSimpleName());
        } finally {
            try (Stream<Path> stream = Files.walk(workspace)) {
                stream.sorted((a, b) -> b.compareTo(a)).forEach(path -> {
                    try {
                        Files.deleteIfExists(path);
                    } catch (Exception ignored) {
                    }
                });
            } catch (Exception ignored) {
            }
        }
    }

    private static com.codeaudit.verifier.model.VerifyResult batchIsolatedFailure(
            com.codeaudit.verifier.model.CandidateDto candidate, String reasonCode, String reason) {
        com.codeaudit.verifier.model.VerifyResult isolated = new com.codeaudit.verifier.model.VerifyResult();
        isolated.setFingerprint(candidate != null ? candidate.getFingerprint() : null);
        isolated.setQueryKey(candidate != null ? candidate.getRuleKey() + ".WORKER_V1" : null);
        isolated.setQueryVersion(com.codeaudit.verifier.service.VerificationExecutor.QUERY_VERSION);
        isolated.setStatus("INCONCLUSIVE");
        isolated.setEvidenceLevel("PARTIAL");
        isolated.setReasonCode(reasonCode);
        isolated.setReason(reason);
        return isolated;
    }

    public VerifyResult result(String runId) {
        return completedResults.get(runId);
    }

    public void cancel(String runId) {
        AtomicBoolean cancellation = cancellationFlags.get(runId);
        if (cancellation != null) {
            cancellation.set(true);
        }
        Future<?> future = futures.remove(runId);
        if (future != null) {
            future.cancel(true);
        }
        VerificationRunStatus current = statuses.get(runId);
        statuses.put(runId, status(runId, "CANCELLED",
                current != null ? current.getProgressPercent() : 0,
                "CANCELLED", "worker cancellation requested",
                current != null ? current.getSubmittedAt() : null,
                current != null ? current.getStartedAt() : null,
                now(), workspaces.get(runId)));
        markTerminal(runId);
        cleanup(runId);
    }

    private void runVerification(String runId,
                                 VerifyRequest request,
                                 AtomicBoolean cancellation,
                                 Path workspace) {
        VerificationRunStatus current = statuses.get(runId);
        String submittedAt = current != null ? current.getSubmittedAt() : now();
        String startedAt = now();
        statuses.put(runId, status(runId, "RUNNING", 20, "VERIFYING",
                "worker verifying", submittedAt, startedAt, null, workspace));
        try {
            if (cancellation.get() || Thread.currentThread().isInterrupted()) {
                statuses.put(runId, status(runId, "CANCELLED", 0, "CANCELLED",
                        "worker cancelled before execution", submittedAt, startedAt, now(), workspace));
                markTerminal(runId);
                return;
            }
            VerifyResult result = verificationExecutor.verifyInWorkspace(request, workspace);
            if (cancellation.get() || Thread.currentThread().isInterrupted()) {
                statuses.put(runId, status(runId, "CANCELLED", 0, "CANCELLED",
                        "worker cancelled during execution", submittedAt, startedAt, now(), workspace));
                markTerminal(runId);
                return;
            }
            completedResults.put(runId, result);
            statuses.put(runId, status(runId, "COMPLETED", 100, "COMPLETED",
                    "worker completed", submittedAt, startedAt, now(), workspace));
        } catch (Exception error) {
            statuses.put(runId, status(runId, "FAILED", 100, "FAILED",
                    error.getMessage(), submittedAt, startedAt, now(), workspace));
        } finally {
            markTerminal(runId);
            futures.remove(runId);
            cancellationFlags.remove(runId);
            cleanup(runId);
        }
    }

    private void markTerminal(String runId) {
        terminalAt.put(runId, System.currentTimeMillis());
    }

    private boolean isTerminal(String runId) {
        return terminalAt.containsKey(runId);
    }

    /** 终态 TTL 淘汰 + 容量上限（本方案 S3-6，对齐 AI_MEM S1-2 / go worker 清理模式）。 */
    void evictExpired() {
        try {
            long now = System.currentTimeMillis();
            for (String runId : terminalAt.keySet()) {
                Long at = terminalAt.get(runId);
                if (at != null && now - at > resultTtlSeconds * 1000L) {
                    removeRun(runId);
                }
            }
            List<Map.Entry<String, Long>> terminalRuns = new ArrayList<>(terminalAt.entrySet());
            if (terminalRuns.size() > maxCompletedRuns) {
                terminalRuns.sort(Comparator.comparing(Map.Entry::getValue));
                for (int i = 0; i < terminalRuns.size() - maxCompletedRuns; i++) {
                    removeRun(terminalRuns.get(i).getKey());
                }
            }
        } catch (Exception ignored) {
            // 清理失败不影响主流程
        }
    }

    private void removeRun(String runId) {
        terminalAt.remove(runId);
        completedResults.remove(runId);
        statuses.remove(runId);
        futures.remove(runId);
        cancellationFlags.remove(runId);
        cleanup(runId);
    }

    private VerificationRunStatus status(String runId,
                                         String state,
                                         int progressPercent,
                                         String stage,
                                         String message,
                                         String submittedAt,
                                         String startedAt,
                                         String completedAt,
                                         Path workspace) {
        VerificationRunStatus status = new VerificationRunStatus();
        status.setRunId(runId);
        status.setState(state);
        status.setProgressPercent(progressPercent);
        status.setStage(stage);
        status.setMessage(message);
        status.setSubmittedAt(submittedAt);
        status.setStartedAt(startedAt);
        status.setCompletedAt(completedAt);
        status.setWorkspacePath(null);
        return status;
    }

    private Path createWorkspace(String runId) {
        try {
            return Files.createTempDirectory("security-agent-verifier-" + runId + "-");
        } catch (Exception error) {
            throw new IllegalStateException("无法创建 Worker 工作目录: " + error.getMessage(), error);
        }
    }

    private void cleanup(String runId) {
        Path workspace = workspaces.remove(runId);
        if (workspace == null) {
            return;
        }
        try (Stream<Path> stream = Files.walk(workspace)) {
            stream
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(path -> {
                        try {
                            Files.deleteIfExists(path);
                        } catch (Exception ignored) {
                        }
                    });
        } catch (Exception ignored) {
        }
    }

    private String now() {
        return OffsetDateTime.now().toString();
    }

    @PreDestroy
    public void shutdown() {
        reaper.shutdownNow();
        executor.shutdown();
    }
}
