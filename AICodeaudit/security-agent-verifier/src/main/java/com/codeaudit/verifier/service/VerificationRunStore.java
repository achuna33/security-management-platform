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
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;
import jakarta.annotation.PreDestroy;

@Service
public class VerificationRunStore {

    private final Map<String, VerifyResult> completedResults = new ConcurrentHashMap<String, VerifyResult>();
    private final Map<String, VerificationRunStatus> statuses = new ConcurrentHashMap<String, VerificationRunStatus>();
    private final Map<String, Future<?>> futures = new ConcurrentHashMap<String, Future<?>>();
    private final Map<String, AtomicBoolean> cancellationFlags = new ConcurrentHashMap<String, AtomicBoolean>();
    private final Map<String, Path> workspaces = new ConcurrentHashMap<String, Path>();
    private final VerificationExecutor verificationExecutor;
    private final ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();

    public VerificationRunStore(VerificationExecutor verificationExecutor) {
        this(verificationExecutor, 1, 2, 32);
    }

    @Autowired
    public VerificationRunStore(VerificationExecutor verificationExecutor,
                                @Value("${security-agent-verifier.async-core-pool-size:1}") int corePoolSize,
                                @Value("${security-agent-verifier.async-max-pool-size:2}") int maxPoolSize,
                                @Value("${security-agent-verifier.async-queue-capacity:32}") int queueCapacity) {
        this.verificationExecutor = verificationExecutor;
        executor.setCorePoolSize(Math.max(1, corePoolSize));
        executor.setMaxPoolSize(Math.max(Math.max(1, corePoolSize), maxPoolSize));
        executor.setQueueCapacity(Math.max(1, queueCapacity));
        executor.setThreadNamePrefix("security-agent-verifier-");
        executor.initialize();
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
                return;
            }
            VerifyResult result = verificationExecutor.verifyInWorkspace(request, workspace);
            if (cancellation.get() || Thread.currentThread().isInterrupted()) {
                statuses.put(runId, status(runId, "CANCELLED", 0, "CANCELLED",
                        "worker cancelled during execution", submittedAt, startedAt, now(), workspace));
                return;
            }
            completedResults.put(runId, result);
            statuses.put(runId, status(runId, "COMPLETED", 100, "COMPLETED",
                    "worker completed", submittedAt, startedAt, now(), workspace));
        } catch (Exception error) {
            statuses.put(runId, status(runId, "FAILED", 100, "FAILED",
                    error.getMessage(), submittedAt, startedAt, now(), workspace));
        } finally {
            futures.remove(runId);
            cancellationFlags.remove(runId);
            cleanup(runId);
        }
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
        executor.shutdown();
    }
}
