package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.agent.SecurityAgentRunService;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.component.SbomBuildService;
import com.codeaudit.code_audit_backend.component.SbomProperties;
import com.codeaudit.code_audit_backend.scan.DbScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanCancelledException;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanPipelineResult;
import com.codeaudit.code_audit_backend.scan.ScanPipelineWorker;
import com.codeaudit.code_audit_backend.scan.ScanResourceGovernor;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;
import com.codeaudit.code_audit_backend.scan.MemoryPressureGuard;
import com.codeaudit.code_audit_backend.scan.ArtifactScanLimitExceededException;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptionsCodec;
import com.codeaudit.code_audit_backend.scan.incremental.ScanScopeSnapshot;
import com.codeaudit.code_audit_backend.license.LicenseGuard;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import com.codeaudit.code_audit_backend.service.impl.AuditTaskServiceImpl;
import com.codeaudit.code_audit_backend.utils.MdcUtils;
import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.neo4j.service.Neo4jFailureClassifier;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmErrorClassifier;
import com.codeaudit.common.error.ErrorCode;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineLanguageSupport;
import org.springframework.context.annotation.Lazy;
import org.springframework.util.StringUtils;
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

    @Autowired
    private SecurityAgentRunService securityAgentRunService;

    @Autowired
    private SbomBuildService sbomBuildService;

    @Autowired
    private SbomProperties sbomProperties;

    @Autowired
    private ScanResourceGovernor scanResourceGovernor;

    @Autowired
    private ScanStageExecutorService scanStageExecutorService;

    @Autowired
    private MemoryPressureGuard memoryPressureGuard;

    @Autowired
    private CallGraphRuntimeConfig callGraphRuntimeConfig;

    @Autowired
    private ScanRequestedDualPublisher scanRequestedDualPublisher;

    @Autowired
    private ScanTaskEventPublisher scanTaskEventPublisher;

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

    /** 运行中流水线 Future（taskId → 提交到 cpu/io 扫描池的任务），供取消入口 interrupt 用。 */
    private final java.util.concurrent.ConcurrentHashMap<Long, Future<?>> pipelineFutures =
            new java.util.concurrent.ConcurrentHashMap<Long, Future<?>>();

    /**
     * 请求中断指定任务的流水线线程（取消入口在置 cancel_requested 标记后调用）。
     *
     * @return true=找到运行中的 Future 并已发起 interrupt；false=任务未在执行
     *         （可能在车道队列排队，由任务开始前的标记检查兜底转 cancelled）
     */
    public boolean requestInterrupt(Long taskId) {
        if (taskId == null) {
            return false;
        }
        Future<?> future = pipelineFutures.get(taskId);
        if (future == null) {
            return false;
        }
        future.cancel(true);
        log.info("Scan task interrupt requested: {}", taskId);
        return true;
    }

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
        // M1 事件入口灰度：任务受理即双写 evt.scan.requested（旁路，默认关，见 ScanRequestedDualPublisher）
        scanRequestedDualPublisher.publishIfEnabled(taskId);
        totalSubmitted.incrementAndGet();
        final long enqueuedAt = System.currentTimeMillis();
        if (getQueueDepth() >= maxQueueDepth) {
            totalRejected.incrementAndGet();
            auditTaskService.failAuditTask(taskId, ErrorCode.SCAN_RESOURCE_BUSY.getCode(),
                    "系统繁忙，任务队列已满，请稍后重试");
            return;
        }
        ThreadPoolExecutor lane = chooseDispatchLane(taskId);
        try {
            lane.execute(MdcUtils.wrap(() -> runWithAdaptiveControl(taskId, enqueuedAt)));
        } catch (RejectedExecutionException ex) {
            totalRejected.incrementAndGet();
            auditTaskService.failAuditTask(taskId, ErrorCode.SCAN_RESOURCE_BUSY.getCode(),
                    "任务调度失败：队列繁忙");
        }
    }

    private void runWithAdaptiveControl(Long taskId, long enqueuedAt) {
        long queueWaitMs = Math.max(0, System.currentTimeMillis() - enqueuedAt);
        totalQueueWaitMs.addAndGet(queueWaitMs);
        queueWaitSamples.incrementAndGet();

        if (!tryAcquireExecutionSlot()) {
            totalRejected.incrementAndGet();
            auditTaskService.failAuditTask(taskId, ErrorCode.SCAN_RESOURCE_BUSY.getCode(),
                    "系统并发已达上限，请稍后重试");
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
                        .artifactPath(baseCtx.getArtifactPath())
                        .artifactSha256(baseCtx.getArtifactSha256())
                        .artifactSize(baseCtx.getArtifactSize())
                        .language(baseCtx.getLanguage())
                        .timeoutSeconds(baseCtx.getTimeoutSeconds())
                        .overwrite(baseCtx.isOverwrite())
                        .skipCallGraph(baseCtx.isSkipCallGraph())
                        .triggerSource(baseCtx.getTriggerSource())
                        .scanOptions(baseCtx.getScanOptions())
                        .progressReporter(reporter)
                        .build();

                Future<ScanPipelineResult> future = chooseScanExecutor(taskSnapshot)
                        .submit(MdcUtils.wrap(() -> scanPipelineWorker.run(executionCtx)));
                pipelineFutures.put(taskId, future);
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
                } catch (java.util.concurrent.CancellationException ce) {
                    // 取消入口 requestInterrupt 触发的 future.cancel(true)：任务已置 cancelled，这里不再重试
                    auditTaskService.cancelAuditTask(taskId);
                    log.info("审计任务已取消: {}", taskId);
                    return;
                } finally {
                    pipelineFutures.remove(taskId, future);
                }

                if (Boolean.TRUE.equals(auditTaskService.getAuditTaskEntityById(taskId).getCancelRequested())) {
                    auditTaskService.cancelAuditTask(taskId);
                    return;
                }

                auditTaskService.completeAuditTask(taskId, pipelineResult.getResultSummaryJson());
                if (sbomProperties.isEnabled() && sbomProperties.isPublishOnScanSuccess()) {
                    try {
                        sbomBuildService.publishTask(taskId);
                    } catch (Exception sbomPublishError) {
                        log.warn("SBOM 发布失败 taskId={}: {}", taskId, sbomPublishError.getMessage());
                    }
                }
                try {
                    securityAgentRunService.enqueueAfterAuditTask(taskId);
                } catch (Exception agentDispatchError) {
                    log.warn("Security Agent 自动派发失败 taskId={}: {}",
                            taskId, agentDispatchError.getMessage());
                }
                // 扫描成功进程内事件：单体部署时 backend 侧监听并自动派发漏洞 AI 审计（受 AI 审计总开关约束）
                scanTaskEventPublisher.taskSucceeded(taskId,
                        task.getProject() != null ? task.getProject().getId() : null,
                        task.getTriggerSource());
                totalSucceeded.incrementAndGet();
                adjustConcurrency(true);
                log.info("审计任务完成: {}", taskId);
                return;
            } catch (ScanCancelledException cancelled) {
                auditTaskService.cancelAuditTask(taskId);
                log.info("审计任务已取消: {}", taskId);
                return;
            } catch (Exception e) {
                Throwable failure = unwrapExecution(e);
                // 取消路由优先于重试/失败：流水线线程经 ExecutionException 包装抛出的
                // ScanCancelledException，或中断产生的任意异常且取消标记已置——统一转 cancelled
                if (failure instanceof ScanCancelledException || isCancelRequested(taskId)) {
                    auditTaskService.cancelAuditTask(taskId);
                    log.info("审计任务已取消: {}", taskId);
                    return;
                }
                log.error("处理审计任务失败: {}, attempt={}", taskId, attempt, e);
                if (Neo4jFailureClassifier.isAuthenticationFailure(failure)) {
                    auditTaskService.failAuditTask(taskId,
                            ErrorCode.SCAN_NEO4J_AUTH_FAILED.getCode(),
                            Neo4jFailureClassifier.buildAuthenticationFailureMessage());
                    totalFailed.incrementAndGet();
                    adjustConcurrency(false);
                    return;
                }
                if (isNonRetryableModelFailure(failure)) {
                    String message = buildModelFailureMessage(failure);
                    log.warn("模型调用不可重试失败，停止重试 taskId={}: {}", taskId, message);
                    auditTaskService.failAuditTask(taskId,
                            classifyModelFailureCode(failure).getCode(), message);
                    totalFailed.incrementAndGet();
                    adjustConcurrency(false);
                    return;
                }
                if (isNonRetryableArtifactLimitFailure(failure)) {
                    String message = buildArtifactLimitFailureMessage(failure);
                    log.warn("制品扫描触发确定性大小限制，不再重试 taskId={}: {}", taskId, message);
                    auditTaskService.failAuditTask(taskId,
                            ErrorCode.ARTIFACT_LIMIT_EXCEEDED.getCode(), message);
                    totalFailed.incrementAndGet();
                    adjustConcurrency(false);
                    return;
                }
                if (isNonRetryableMemoryFailure(failure)) {
                    String message = "附加安全规则扫描因 JVM 内存不足停止，本次审计未重试；请降低扫描并发或制品扫描限制后重试";
                    log.warn("制品扫描触发内存限制，不再重试 taskId={}: {}", taskId, message);
                    auditTaskService.failAuditTask(taskId,
                            ErrorCode.SCAN_MEMORY_LIMIT_EXCEEDED.getCode(), message);
                    totalFailed.incrementAndGet();
                    adjustConcurrency(false);
                    return;
                }
                if (attempt >= maxAttempts) {
                    String message = failure.getMessage() != null ? failure.getMessage() : e.getMessage();
                    auditTaskService.failAuditTask(taskId,
                            ErrorCode.SCAN_ENGINE_FAILED.getCode(), message);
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
                    auditTaskService.failAuditTask(taskId,
                            ErrorCode.SCAN_CANCELLED.getCode(), "重试等待被中断");
                    totalFailed.incrementAndGet();
                    adjustConcurrency(false);
                    return;
                }
            } finally {
                // 流水线不删除上传制品
            }
        }
    }

    /** 取消标记读取（轻量投影查询）；读失败按未取消处理，走常规失败路径。 */
    private boolean isCancelRequested(Long taskId) {
        try {
            return auditTaskServiceImpl.isCancelRequested(taskId);
        } catch (Exception ex) {
            log.warn("读取取消标记失败 taskId={}: {}", taskId, ex.getMessage());
            return false;
        }
    }

    static Throwable unwrapExecution(Throwable failure) {
        Throwable current = failure;
        while (current instanceof java.util.concurrent.ExecutionException
                || current instanceof java.util.concurrent.CompletionException) {
            if (current.getCause() == null) {
                break;
            }
            current = current.getCause();
        }
        return current == null ? failure : current;
    }

    static boolean isNonRetryableModelFailure(Throwable failure) {
        Throwable current = failure;
        while (current != null) {
            String message = current.getMessage();
            if (LlmErrorClassifier.isQuotaExhausted(message)) {
                return true;
            }
            if (message != null) {
                String normalized = message.toLowerCase(java.util.Locale.ROOT);
                if (normalized.contains("invalid_api_key")
                        || normalized.contains("api key 无效")
                        || normalized.contains("engine_not_configured")
                        || normalized.contains("没有可用的模型")
                        || normalized.contains("指定的模型不存在")
                        || normalized.contains("glm 错误码 1113")
                        || normalized.contains("glm 调用失败")
                        || normalized.contains("技能引擎模型调用失败")) {
                    return true;
                }
            }
            current = current.getCause();
        }
        return false;
    }

    static ErrorCode classifyModelFailureCode(Throwable failure) {
        Throwable current = failure;
        while (current != null) {
            String message = current.getMessage();
            if (LlmErrorClassifier.isQuotaExhausted(message)) {
                return ErrorCode.LLM_QUOTA_EXHAUSTED;
            }
            if (message != null) {
                String normalized = message.toLowerCase(java.util.Locale.ROOT);
                if (normalized.contains("engine_not_configured")) {
                    return ErrorCode.ENGINE_NOT_CONFIGURED;
                }
                if (normalized.contains("invalid_api_key") || normalized.contains("api key 无效")) {
                    return ErrorCode.SHARED_KEY_DECRYPT_FAILED;
                }
            }
            current = current.getCause();
        }
        return ErrorCode.LLM_ENGINE_ERROR;
    }

    static String buildModelFailureMessage(Throwable failure) {
        Throwable unwrapped = unwrapExecution(failure);
        String raw = unwrapped.getMessage();
        String human = LlmErrorClassifier.humanize(raw);
        if (human != null && !human.trim().isEmpty()) {
            if (human.startsWith("技能引擎模型调用失败") || human.startsWith("GLM 调用失败")
                    || human.startsWith("模型供应商")) {
                return human;
            }
            return "技能引擎模型调用失败：" + human;
        }
        return raw != null && !raw.trim().isEmpty() ? raw : "技能引擎模型调用失败";
    }

    static boolean isNonRetryableArtifactLimitFailure(Throwable failure) {
        Throwable current = failure;
        while (current != null) {
            if (current instanceof ArtifactScanLimitExceededException) {
                return true;
            }
            String message = current.getMessage();
            if (message != null) {
                String normalized = message.toLowerCase(java.util.Locale.ROOT);
                if (normalized.contains("artifact detector entry exceeds max size")
                        || normalized.contains("artifact detector entries exceed total max size")
                        || normalized.contains("artifact entry exceeds max size")
                        || normalized.contains("artifact entries exceed total max size")) {
                    return true;
                }
            }
            current = current.getCause();
        }
        return false;
    }

    static boolean isNonRetryableMemoryFailure(Throwable failure) {
        Throwable current = failure;
        while (current != null) {
            if (current instanceof OutOfMemoryError) {
                return true;
            }
            String message = current.getMessage();
            if (message != null) {
                String normalized = message.toLowerCase(java.util.Locale.ROOT);
                if (normalized.contains("java heap space")
                        || normalized.contains("gc overhead limit exceeded")
                        || normalized.contains("outofmemoryerror")) {
                    return true;
                }
            }
            current = current.getCause();
        }
        return false;
    }

    private static String buildArtifactLimitFailureMessage(Throwable failure) {
        if (failure instanceof ArtifactScanLimitExceededException
                && failure.getMessage() != null
                && !failure.getMessage().trim().isEmpty()) {
            return failure.getMessage();
        }
        return "制品包含超过附加检测器大小限制的归档条目，请调整制品或扫描限制后重试";
    }

    private ScanExecutionContext buildContext(AuditTask task) {
        boolean overwrite = Boolean.TRUE.equals(task.getOverwriteScan());
        boolean skipCallGraph = Boolean.TRUE.equals(task.getSkipCallGraph());
        ScanOptions scanOptions = scanOptionsCodec.decode(task.getScanOptionsJson());
        if (scanOptions == null) {
            scanOptions = new ScanOptions();
        }
        if (task.getScopeFingerprint() != null && !task.getScopeFingerprint().trim().isEmpty()) {
            scanOptions.setScopeFingerprint(task.getScopeFingerprint().trim());
        }
        ScanScopeSnapshot scanScopeSnapshot = ScanScopeSnapshot.from(
                task.getEngine(),
                scanOptions,
                callGraphRuntimeConfig.resolvedUnpackMaxDepth());
        return ScanExecutionContext.builder()
                .taskId(task.getId())
                .projectId(task.getProject().getId())
                .revision(task.getRevision())
                .engine(task.getEngine())
                .fileUuid(task.getFileUuid())
                .artifactFilename(resolveArtifactFilename(task))
                .artifactPath(task.getFilePath())
                .artifactSha256(task.getArtifactSha256())
                .artifactSize(task.getArtifactSize())
                .language(resolveTaskLanguage(task))
                .timeoutSeconds(task.getTimeoutSeconds())
                .overwrite(overwrite)
                .skipCallGraph(skipCallGraph)
                .triggerSource(task.getTriggerSource())
                .scanOptions(scanOptions)
                .scanScopeSnapshot(scanScopeSnapshot)
                .progressReporter(null)
                .build();
    }

    private String resolveArtifactFilename(AuditTask task) {
        if (task == null) {
            return null;
        }
        if (task.getFilePath() != null && !task.getFilePath().trim().isEmpty()) {
            java.nio.file.Path path = java.nio.file.Paths.get(task.getFilePath());
            java.nio.file.Path fileName = path.getFileName();
            if (fileName != null) {
                return fileName.toString();
            }
        }
        return task.getFileUuid();
    }

    private String resolveTaskLanguage(AuditTask task) {
        if (task == null || task.getProject() == null) {
            return LanguageCodes.JAVA;
        }
        // M3/TODO-098：polyglot fan-out 任务的引擎自带语言域（NODE_SAST=javascript 等），
        // 项目主语言对次引擎无意义（否则触发「仅支持 X 项目」断言）
        if (StringUtils.hasText(task.getEngine())) {
            String engineLanguage = AnalysisEngineLanguageSupport.languageForEngine(task.getEngine());
            if (StringUtils.hasText(engineLanguage)) {
                return engineLanguage;
            }
        }
        return LanguageCodes.normalize(task.getProject().getLanguage());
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
        metrics.put("resourceGovernor", scanResourceGovernor.snapshot());
        metrics.put("stageExecutors", scanStageExecutorService.snapshot());
        metrics.put("memoryGuard", memoryPressureGuard.snapshot());
        return metrics;
    }

    public int getQueueDepthSnapshot() {
        return getQueueDepth();
    }

    public int getMaxQueueDepthSnapshot() {
        return maxQueueDepth;
    }

    private int getQueueDepth() {
        return fastLaneExecutor.getQueue().size()
                + normalLaneExecutor.getQueue().size()
                + cpuScanExecutor.getQueue().size()
                + ioScanExecutor.getQueue().size();
    }

    @PreDestroy
    public void shutdownExecutors() {
        pipelineFutures.clear();
        fastLaneExecutor.shutdownNow();
        normalLaneExecutor.shutdownNow();
        cpuScanExecutor.shutdownNow();
        ioScanExecutor.shutdownNow();
    }
}
