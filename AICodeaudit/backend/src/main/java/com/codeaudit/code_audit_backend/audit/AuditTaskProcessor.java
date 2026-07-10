package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.scan.DbScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanCancelledException;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanPipelineResult;
import com.codeaudit.code_audit_backend.scan.ScanPipelineWorker;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptionsCodec;
import com.codeaudit.code_audit_backend.license.LicenseGuard;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import com.codeaudit.code_audit_backend.service.impl.AuditTaskServiceImpl;
import com.codeaudit.code_audit_backend.utils.MdcUtils;
import com.codeaudit.code_audit_backend.model.AuditTask;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Lazy;
import org.springframework.scheduling.annotation.Async;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import javax.annotation.PreDestroy;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

@Slf4j
@Component
public class AuditTaskProcessor {

    @Autowired
    @Lazy
    private AuditTaskService auditTaskService;

    @Autowired
    @Lazy
    private AuditTaskServiceImpl auditTaskServiceImpl;

    @Autowired
    @Lazy
    private ScanPipelineWorker scanPipelineWorker;

    @Autowired
    private LicenseGuard licenseGuard;

    @Autowired
    private ScanOptionsCodec scanOptionsCodec;

    @Value("${audit.task.adaptive.min-concurrency:2}")
    private int minConcurrency;

    @Value("${audit.task.adaptive.max-concurrency:8}")
    private int maxConcurrency;

    @Value("${audit.task.backpressure.max-queue-depth:240}")
    private int maxQueueDepth;

    @Value("${audit.task.backpressure.acquire-timeout-ms:1500}")
    private long acquireTimeoutMs;

    private final AtomicInteger activeExecutions = new AtomicInteger(0);
    private final AtomicInteger dynamicConcurrency = new AtomicInteger(4);
    private final AtomicInteger successStreak = new AtomicInteger(0);

    private final AtomicLong totalSubmitted = new AtomicLong(0);
    private final AtomicLong totalSucceeded = new AtomicLong(0);
    private final AtomicLong totalFailed = new AtomicLong(0);
    private final AtomicLong totalRejected = new AtomicLong(0);
    private final AtomicLong totalRetried = new AtomicLong(0);
    private final AtomicLong totalTimeout = new AtomicLong(0);
    private final AtomicLong totalQueueWaitMs = new AtomicLong(0);
    private final AtomicLong queueWaitSamples = new AtomicLong(0);

    private final ThreadPoolExecutor fastLaneExecutor = new ThreadPoolExecutor(
            2, 4, 60, TimeUnit.SECONDS,
            new ArrayBlockingQueue<Runnable>(80),
            new ThreadPoolExecutor.AbortPolicy()
    );

    private final ThreadPoolExecutor normalLaneExecutor = new ThreadPoolExecutor(
            2, 6, 60, TimeUnit.SECONDS,
            new ArrayBlockingQueue<Runnable>(160),
            new ThreadPoolExecutor.AbortPolicy()
    );

    private final ThreadPoolExecutor cpuScanExecutor = new ThreadPoolExecutor(
            Math.max(2, Runtime.getRuntime().availableProcessors() / 2),
            Math.max(4, Runtime.getRuntime().availableProcessors()),
            60, TimeUnit.SECONDS,
            new ArrayBlockingQueue<Runnable>(120),
            new ThreadPoolExecutor.AbortPolicy()
    );

    private final ThreadPoolExecutor ioScanExecutor = new ThreadPoolExecutor(
            4, 10, 60, TimeUnit.SECONDS,
            new ArrayBlockingQueue<Runnable>(240),
            new ThreadPoolExecutor.AbortPolicy()
    );

    @Async
    public void processAuditTask(Long taskId) {
        licenseGuard.requireValid();
        totalSubmitted.incrementAndGet();
        final long enqueuedAt = System.currentTimeMillis();
        if (getQueueDepth() >= maxQueueDepth) {
            totalRejected.incrementAndGet();
            auditTaskService.failAuditTask(taskId, "系统繁忙，任务队列已满，请稍后重试");
            return;
        }
        ThreadPoolExecutor lane = chooseDispatchLane(taskId);
        try {
            lane.execute(MdcUtils.wrap(() -> runWithAdaptiveControl(taskId, enqueuedAt)));
        } catch (RejectedExecutionException ex) {
            totalRejected.incrementAndGet();
            auditTaskService.failAuditTask(taskId, "任务调度失败：队列繁忙");
        }
    }

    private void runWithAdaptiveControl(Long taskId, long enqueuedAt) {
        long queueWaitMs = Math.max(0, System.currentTimeMillis() - enqueuedAt);
        totalQueueWaitMs.addAndGet(queueWaitMs);
        queueWaitSamples.incrementAndGet();

        if (!tryAcquireExecutionSlot()) {
            totalRejected.incrementAndGet();
            auditTaskService.failAuditTask(taskId, "系统并发已达上限，请稍后重试");
            return;
        }
        try {
            runTaskWithRetry(taskId);
        } finally {
            activeExecutions.decrementAndGet();
        }
    }

    private void runTaskWithRetry(Long taskId) {
        log.info("开始处理审计任务: {}", taskId);
        AuditTask task = auditTaskService.getAuditTaskEntityById(taskId);
        int maxAttempts = (task.getMaxRetries() == null ? 0 : task.getMaxRetries()) + 1;
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            try {
                task = auditTaskService.getAuditTaskEntityById(taskId);
                if (Boolean.TRUE.equals(task.getCancelRequested())) {
                    auditTaskService.cancelAuditTask(taskId);
                    return;
                }
                auditTaskService.startAuditTask(taskId);
                auditTaskServiceImpl.updateTaskProgress(taskId, 1, ScanStage.PREPARE.name());

                AuditTask taskSnapshot = task;
                ScanExecutionContext baseCtx = buildContext(taskSnapshot);
                DbScanProgressReporter reporter = new DbScanProgressReporter(
                        taskId, auditTaskServiceImpl);
                final ScanExecutionContext executionCtx = ScanExecutionContext.builder()
                        .taskId(baseCtx.getTaskId())
                        .projectId(baseCtx.getProjectId())
                        .revision(baseCtx.getRevision())
                        .engine(baseCtx.getEngine())
                        .fileUuid(baseCtx.getFileUuid())
                        .artifactFilename(baseCtx.getArtifactFilename())
                        .overwrite(baseCtx.isOverwrite())
                        .skipCallGraph(baseCtx.isSkipCallGraph())
                        .triggerSource(baseCtx.getTriggerSource())
                        .scanOptions(baseCtx.getScanOptions())
                        .progressReporter(reporter)
                        .build();

                Future<ScanPipelineResult> future = chooseScanExecutor(taskSnapshot)
                        .submit(MdcUtils.wrap(() -> scanPipelineWorker.run(executionCtx)));
                ScanPipelineResult pipelineResult;
                try {
                    int timeoutSeconds = task.getTimeoutSeconds() == null ? 1800 : task.getTimeoutSeconds();
                    pipelineResult = future.get(timeoutSeconds, TimeUnit.SECONDS);
                } catch (TimeoutException te) {
                    future.cancel(true);
                    totalTimeout.incrementAndGet();
                    auditTaskServiceImpl.markTaskTimeout(taskId, "任务执行超时");
                    adjustConcurrency(false);
                    log.warn("任务超时: {}", taskId);
                    return;
                }

                if (Boolean.TRUE.equals(auditTaskService.getAuditTaskEntityById(taskId).getCancelRequested())) {
                    auditTaskService.cancelAuditTask(taskId);
                    return;
                }

                auditTaskService.completeAuditTask(taskId, pipelineResult.getResultSummaryJson());
                totalSucceeded.incrementAndGet();
                adjustConcurrency(true);
                log.info("审计任务完成: {}", taskId);
                return;
            } catch (ScanCancelledException cancelled) {
                auditTaskService.cancelAuditTask(taskId);
                log.info("审计任务已取消: {}", taskId);
                return;
            } catch (Exception e) {
                log.error("处理审计任务失败: {}, attempt={}", taskId, attempt, e);
                if (attempt >= maxAttempts) {
                    auditTaskService.failAuditTask(taskId, e.getMessage());
                    totalFailed.incrementAndGet();
                    adjustConcurrency(false);
                    return;
                }
                totalRetried.incrementAndGet();
                long backoffMs = computeBackoffWithJitter(attempt);
                try {
                    Thread.sleep(backoffMs);
                } catch (InterruptedException interruptedException) {
                    Thread.currentThread().interrupt();
                    auditTaskService.failAuditTask(taskId, "重试等待被中断");
                    totalFailed.incrementAndGet();
                    adjustConcurrency(false);
                    return;
                }
            } finally {
                // 流水线不删除上传制品
            }
        }
    }

    private ScanExecutionContext buildContext(AuditTask task) {
        boolean overwrite = task.getOverwriteScan() == null || Boolean.TRUE.equals(task.getOverwriteScan());
        boolean skipCallGraph = Boolean.TRUE.equals(task.getSkipCallGraph());
        ScanOptions scanOptions = scanOptionsCodec.decode(task.getScanOptionsJson());
        return ScanExecutionContext.builder()
                .taskId(task.getId())
                .projectId(task.getProject().getId())
                .revision(task.getRevision())
                .engine(task.getEngine())
                .fileUuid(task.getFileUuid())
                .artifactFilename(null)
                .overwrite(overwrite)
                .skipCallGraph(skipCallGraph)
                .triggerSource(task.getTriggerSource())
                .scanOptions(scanOptions)
                .progressReporter(null)
                .build();
    }

    private long computeBackoffWithJitter(int attempt) {
        long base = (long) Math.min(30000, Math.pow(2, attempt - 1) * 1000L);
        long jitter = ThreadLocalRandom.current().nextLong(250, 1250);
        return base + jitter;
    }

    private ThreadPoolExecutor chooseDispatchLane(Long taskId) {
        AuditTask task = auditTaskService.getAuditTaskEntityById(taskId);
        int timeoutSeconds = task.getTimeoutSeconds() == null ? 1800 : task.getTimeoutSeconds();
        if (timeoutSeconds <= 600) {
            return fastLaneExecutor;
        }
        return normalLaneExecutor;
    }

    private ThreadPoolExecutor chooseScanExecutor(AuditTask task) {
        if (task.getScanType() == AuditTask.ScanType.STATIC) {
            return cpuScanExecutor;
        }
        return ioScanExecutor;
    }

    private boolean tryAcquireExecutionSlot() {
        long deadline = System.currentTimeMillis() + acquireTimeoutMs;
        while (System.currentTimeMillis() <= deadline) {
            int inflight = activeExecutions.get();
            int limit = dynamicConcurrency.get();
            if (inflight >= limit) {
                try {
                    Thread.sleep(30);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return false;
                }
                continue;
            }
            if (activeExecutions.compareAndSet(inflight, inflight + 1)) {
                return true;
            }
        }
        return false;
    }

    private void adjustConcurrency(boolean success) {
        if (success) {
            int streak = successStreak.incrementAndGet();
            if (streak >= 5) {
                successStreak.set(0);
                dynamicConcurrency.updateAndGet(current -> Math.min(current + 1, maxConcurrency));
            }
            return;
        }
        successStreak.set(0);
        dynamicConcurrency.updateAndGet(current -> Math.max(minConcurrency, current - 1));
    }

    @Scheduled(fixedDelay = 300000)
    public void cleanupTempResources() {
        try {
            // 停止定时清理文件，保留上传的文件
            // log.info("定时清理任务执行，已停止删除文件");
            /*
             * Path uploadPath = Paths.get("uploads");
             * if (!Files.exists(uploadPath)) {
             * return;
             * }
             * Files.walk(uploadPath)
             * .sorted(Comparator.reverseOrder())
             * .filter(path -> !path.equals(uploadPath))
             * .filter(path -> {
             * try {
             * return Files.isRegularFile(path)
             * && Files.getLastModifiedTime(path).toMillis() < System.currentTimeMillis() -
             * TimeUnit.DAYS.toMillis(2);
             * } catch (Exception e) {
             * return false;
             * }
             * })
             * .forEach(path -> {
             * try {
             * Files.deleteIfExists(path);
             * } catch (Exception e) {
             * log.warn("定时清理失败: {}", path, e);
             * }
             * });
             */
        } catch (Exception e) {
            // log.warn("定时清理任务失败", e);
        }
    }

    public Map<String, Object> getRuntimeMetrics() {
        Map<String, Object> metrics = new HashMap<>();
        long samples = queueWaitSamples.get();
        long avgQueueWaitMs = samples == 0 ? 0 : totalQueueWaitMs.get() / samples;
        metrics.put("submittedTotal", totalSubmitted.get());
        metrics.put("succeededTotal", totalSucceeded.get());
        metrics.put("failedTotal", totalFailed.get());
        metrics.put("rejectedTotal", totalRejected.get());
        metrics.put("retriedTotal", totalRetried.get());
        metrics.put("timeoutTotal", totalTimeout.get());
        metrics.put("queueDepth", getQueueDepth());
        metrics.put("activeExecutions", activeExecutions.get());
        metrics.put("dynamicConcurrency", dynamicConcurrency.get());
        metrics.put("avgQueueWaitMs", avgQueueWaitMs);
        metrics.put("fastLaneQueue", fastLaneExecutor.getQueue().size());
        metrics.put("normalLaneQueue", normalLaneExecutor.getQueue().size());
        metrics.put("cpuScanQueue", cpuScanExecutor.getQueue().size());
        metrics.put("ioScanQueue", ioScanExecutor.getQueue().size());
        return metrics;
    }

    private int getQueueDepth() {
        return fastLaneExecutor.getQueue().size()
                + normalLaneExecutor.getQueue().size()
                + cpuScanExecutor.getQueue().size()
                + ioScanExecutor.getQueue().size();
    }

    @PreDestroy
    public void shutdownExecutors() {
        fastLaneExecutor.shutdownNow();
        normalLaneExecutor.shutdownNow();
        cpuScanExecutor.shutdownNow();
        ioScanExecutor.shutdownNow();
    }
}
