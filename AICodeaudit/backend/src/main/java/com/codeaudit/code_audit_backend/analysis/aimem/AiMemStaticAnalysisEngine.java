package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.common.error.ErrorCode;

import com.codeaudit.code_audit_backend.analysis.AnalysisCapabilities;
import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisHandle;
import com.codeaudit.code_audit_backend.analysis.AnalysisMetrics;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.AnalysisRunService;
import com.codeaudit.code_audit_backend.analysis.AnalysisState;
import com.codeaudit.code_audit_backend.analysis.AnalysisStatus;
import com.codeaudit.code_audit_backend.analysis.StaticAnalysisEngine;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;
import com.codeaudit.code_audit_backend.analysis.aimem.worker.AiMemWorkerClient;
import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import javax.annotation.PostConstruct;
import javax.annotation.PreDestroy;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * AI 技能引擎（方案《AI技能引擎与验证服务分离落地方案》S1 执行模型修正版）：
 * <ul>
 *   <li>submit 有界 executor 化（并发/队列可配，满则快速失败），提交即返回 QUEUED；</li>
 *   <li>run 级双预算：时间闸（run-timeout-seconds，看门狗强制）+ token 闸（max-tokens-per-run）；</li>
 *   <li>取消传播：Future.cancel(true) 中断 LLM 流（SSE latch 响应）与 CLI 子进程（destroyForcibly），
 *       终态同步落 AnalysisRun（CANCELLED）；</li>
 *   <li>内部降级显式化：PI_AGENT→ONE_SHOT 回落标注 AI_MEM_AGENT_TO_ONESHOT；</li>
 *   <li>终态结果 TTL + 容量上限（看门狗清理），query 在淘汰后从 AnalysisRun 事实源重建；</li>
 *   <li>停机 drain 窗口 + 超窗终态化（AI_MEM_SHUTDOWN_INTERRUPTED），不裸切线程。</li>
 * </ul>
 * 回滚开关：analysis.ai-mem.async-executor.enabled=false 回到同步 submit（保留一个版本）。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class AiMemStaticAnalysisEngine implements StaticAnalysisEngine {

    private static final ObjectMapper AUDIT_SUMMARY_MAPPER = new ObjectMapper();

    private static final String DEGRADED_AGENT_TO_ONESHOT = "AI_MEM_AGENT_TO_ONESHOT";
    private static final String CODE_QUEUE_FULL = "AI_MEM_QUEUE_FULL";
    private static final String CODE_SHUTDOWN_INTERRUPTED = "AI_MEM_SHUTDOWN_INTERRUPTED";
    private static final long COLLECT_GRACE_MILLIS = 120_000L;
    private static final long FORCE_FINALIZE_GRACE_MILLIS = 30_000L;

    private final AnalysisRunService analysisRunService;
    private final AnalysisRunRepository analysisRunRepository;
    private final AiMemEngineProperties properties;
    private final AiMemCliAuditor cliAuditor;
    private final AiMemLlmAuditor llmAuditor;
    private final AiMemFindingPersistenceService findingPersistenceService;
    private final AiMemWorkerClient aiMemWorkerClient;

    private final Map<String, RunEntry> runs = new ConcurrentHashMap<String, RunEntry>();
    private ThreadPoolExecutor executor;
    private ScheduledExecutorService watchdog;
    private volatile boolean shuttingDown;

    @PostConstruct
    void initExecutionModel() {
        if (properties.isAsyncExecutorEnabled()) {
            ThreadFactory factory = new ThreadFactory() {
                private final AtomicInteger seq = new AtomicInteger(1);

                @Override
                public Thread newThread(Runnable runnable) {
                    Thread thread = new Thread(runnable, "ai-mem-executor-" + seq.getAndIncrement());
                    thread.setDaemon(true);
                    return thread;
                }
            };
            // AbortPolicy：队列满必须快速失败，不允许 CallerRuns 挤占调用线程
            this.executor = new ThreadPoolExecutor(
                    properties.getConcurrency(), properties.getConcurrency(),
                    60L, TimeUnit.SECONDS,
                    new LinkedBlockingQueue<Runnable>(properties.getQueueCapacity()),
                    factory,
                    new ThreadPoolExecutor.AbortPolicy());
            this.executor.allowCoreThreadTimeOut(true);
        }
        this.watchdog = Executors.newSingleThreadScheduledExecutor(new ThreadFactory() {
            @Override
            public Thread newThread(Runnable runnable) {
                Thread thread = new Thread(runnable, "ai-mem-watchdog");
                thread.setDaemon(true);
                return thread;
            }
        });
        this.watchdog.scheduleWithFixedDelay(new Runnable() {
            @Override
            public void run() {
                try {
                    watchdogTick();
                } catch (Throwable t) {
                    log.debug("AI_MEM 看门狗 tick 异常: {}", t.getMessage());
                }
            }
        }, 5L, 5L, TimeUnit.SECONDS);
    }

    @PreDestroy
    void shutdownGracefully() {
        shuttingDown = true;
        if (watchdog != null) {
            watchdog.shutdown();
        }
        long drainMillis = properties.getShutdownDrainSeconds() * 1000L;
        if (executor != null) {
            try {
                executor.shutdown();
                if (!executor.awaitTermination(drainMillis, TimeUnit.MILLISECONDS)) {
                    executor.shutdownNow();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                executor.shutdownNow();
            }
        }
        // 停机窗口内仍未终态的 run：显式终态化，不允许悬死 RUNNING（方案 S1-8）
        for (RunEntry entry : runs.values()) {
            if (!entry.isTerminal()) {
                finalizeFailure(entry, AnalysisState.FAILED, CODE_SHUTDOWN_INTERRUPTED,
                        CODE_SHUTDOWN_INTERRUPTED + ": 停机窗口内未完成，run 已终态化");
            }
        }
    }

    @Override
    public String engineCode() {
        return AnalysisEngineCodes.AI_MEM;
    }

    @Override
    public java.util.Set<String> engineCodes() {
        return new HashSet<String>(Arrays.asList(
                AnalysisEngineCodes.AI_MEM,
                "ai-mem",
                "AI技能引擎",
                "AI 技能引擎",
                "AI审计引擎",
                "AI 审计引擎"
        ));
    }

    @Override
    public AnalysisCapabilities capabilities() {
        return AnalysisCapabilities.builder()
                .languages(new HashSet<String>(Arrays.asList("java", "go", "php", "csharp", "python", "javascript")))
                .sourceAnalysis(true)
                .bytecodeAnalysis(false)
                .mixedArtifactAnalysis(false)
                .callGraph(false)
                .pointsTo(false)
                .contextSensitive(false)
                .fieldSensitive(false)
                .flowSensitive(false)
                .incremental(false)
                .frameworkModels(true)
                .evidencePath(true)
                .cancellation(true)
                .legacyNeo4jTaint(false)
                .externalProcess(properties.isCliEnabled())
                .requiresSastPermit(false)
                .build();
    }

    @Override
    public AnalysisHandle submit(AnalysisRequest request) throws IOException {
        validateRequest(request);
        RunEntry entry = new RunEntry(request,
                System.currentTimeMillis() + properties.getRunTimeoutSeconds() * 1000L,
                properties.getMaxTokensPerRun());
        runs.put(request.getAnalysisRunId(), entry);
        analysisRunService.start(request, engineCode());
        if (executor == null) {
            // 回滚路径：同步执行（保留一个版本）
            Throwable failure = runTask(entry);
            if (failure != null) {
                rethrow(failure);
            }
            return AnalysisHandle.of(request.getAnalysisRunId(), engineCode(), entry.getState());
        }
        try {
            entry.future = executor.submit(new java.util.concurrent.Callable<Throwable>() {
                @Override
                public Throwable call() {
                    return runTask(entry);
                }
            });
        } catch (RejectedExecutionException e) {
            runs.remove(request.getAnalysisRunId());
            String message = CODE_QUEUE_FULL + ": 执行队列已满（并发 " + properties.getConcurrency()
                    + " / 队列 " + properties.getQueueCapacity() + "），任务被快速拒绝";
            analysisRunService.fail(request, engineCode(), new IOException(message));
            throw new IOException("AI 技能引擎" + message + "，请稍后重试或调整 analysis.ai-mem.concurrency/queue-capacity");
        }
        return AnalysisHandle.of(request.getAnalysisRunId(), engineCode(), AnalysisState.QUEUED);
    }

    @Override
    public AnalysisStatus query(String analysisRunId) {
        RunEntry entry = runs.get(analysisRunId);
        if (entry != null) {
            AnalysisState state = entry.getState();
            return AnalysisStatus.builder()
                    .analysisRunId(analysisRunId)
                    .engine(engineCode())
                    .state(state)
                    .auditSummary(entry.getResult() != null ? entry.getResult().getAuditSummary() : null)
                    .progressPercent(state == AnalysisState.COMPLETED ? 100 : (state == AnalysisState.RUNNING ? 50 : 0))
                    .stage(state.name())
                    .build();
        }
        // 终态结果已被 TTL 淘汰：从 AnalysisRun 事实源重建状态（方案 S1-2）
        AnalysisRun run = analysisRunRepository.findByAnalysisRunId(analysisRunId).orElse(null);
        if (run == null) {
            // 未知 runId（submit 必经 analysisRunService.start 落行，无行即从未提交）：
            // 显式失败，不允许调用方按 QUEUED 无限等待
            return AnalysisStatus.builder()
                    .analysisRunId(analysisRunId)
                    .engine(engineCode())
                    .state(AnalysisState.FAILED)
                    .progressPercent(0)
                    .stage("UNKNOWN_RUN")
                    .build();
        }
        AnalysisState state = mapRunStatus(run.getStatus());
        Map<String, Object> persistedSummary = parseAuditSummary(run.getAuditSummaryJson());
        return AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(engineCode())
                .state(state)
                .auditSummary(persistedSummary)
                .progressPercent(state == AnalysisState.COMPLETED ? 100 : 0)
                .stage(state.name())
                .build();
    }

    @Override
    public AnalysisResult collect(String analysisRunId) throws IOException {
        long deadline = System.currentTimeMillis()
                + properties.getRunTimeoutSeconds() * 1000L + COLLECT_GRACE_MILLIS;
        while (true) {
            RunEntry entry = runs.get(analysisRunId);
            if (entry == null) {
                // 终态结果已被 TTL 淘汰：从 AnalysisRun 事实源重建而非报错（方案 S1-2）。
                // COMPLETED 时 findings 早已落库，此处只重建状态壳，findings 为空。
                AnalysisRun run = analysisRunRepository.findByAnalysisRunId(analysisRunId).orElse(null);
                if (run != null && run.getStatus() == AnalysisRun.RunStatus.COMPLETED) {
                    return AnalysisResult.builder()
                            .analysisRunId(analysisRunId)
                            .state(AnalysisState.COMPLETED)
                            .completeness(run.getCompletenessStatus() != null
                                    ? run.getCompletenessStatus() : AnalysisCompleteness.PARTIAL)
                            .engine(engineCode())
                            .requestedEngine(engineCode())
                            .effectiveEngine(run.getEffectiveEngine() != null
                                    ? run.getEffectiveEngine() : engineCode())
                            .auditSummary(parseAuditSummary(run.getAuditSummaryJson()))
                            .findings(Collections.<UnifiedFinding>emptyList())
                            .legacyRuleResults(Collections.<Long, List<Map<String, Object>>>emptyMap())
                            .degradedReason("AI_MEM_RESULT_EVICTED")
                            .build();
                }
                if (run != null) {
                    throw new IOException("AI 技能引擎 run 终态=" + run.getStatus()
                            + "（结果已淘汰，详情见 AnalysisRun.errorMessage）: " + analysisRunId);
                }
                throw new IllegalStateException("分析结果尚未完成或不存在: " + analysisRunId);
            }
            if (entry.isTerminal()) {
                AnalysisResult result = entry.getResult();
                if (result != null) {
                    return result;
                }
                throw new IOException("AI 技能引擎 run 终态="
                        + entry.getState() + " code=" + entry.getFailureCode()
                        + (entry.getFailureMessage() != null ? (" reason=" + entry.getFailureMessage()) : ""));
            }
            if (System.currentTimeMillis() > deadline) {
                throw new IOException("AI 技能引擎等待终态超时: " + analysisRunId);
            }
            try {
                Thread.sleep(200L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("AI 技能引擎等待被中断: " + analysisRunId, e);
            }
        }
    }

    @Override
    public void cancel(String analysisRunId) {
        RunEntry entry = runs.get(analysisRunId);
        if (entry == null) {
            return;
        }
        entry.markCancelled();
        java.util.concurrent.Future<?> future = entry.getFuture();
        if (future != null) {
            future.cancel(true);
        }
        // 两种竞态兜底（首写胜出，与执行线程的 finalize 去重）：
        // 1) 任务尚在队列：FutureTask 被取消后 run() 不再执行，必须由本方法终态化；
        // 2) 同步路径（executor == null）：无后台线程，同样在此终态化。
        if (!entry.isTerminal()) {
            finalizeFailure(entry, AnalysisState.CANCELLED,
                    ErrorCode.AI_MEM_CANCELLED.getCode(), "AI 技能引擎 run 已取消");
        }
    }

    /** 测试可见的 run 执行态访问器。 */
    RunEntry runEntry(String analysisRunId) {
        return runs.get(analysisRunId);
    }

    /** 引擎执行体：异常全部就地终态化，返回失败原因供同步路径 rethrow。 */
    private Throwable runTask(RunEntry entry) {
        if (entry.isCancelled()) {
            finalizeFailure(entry, AnalysisState.CANCELLED,
                    ErrorCode.AI_MEM_CANCELLED.getCode(), "AI 技能引擎 run 已在启动前取消");
            return new AiMemRunAbortedException(ErrorCode.AI_MEM_CANCELLED, "run 已取消");
        }
        entry.setState(AnalysisState.RUNNING);
        try {
            AnalysisResult result = executeAudit(entry);
            // 首写胜出必须贯通到 DB 事实源：看门狗/取消已终态化时，
            // 迟到的成功不得再把 AnalysisRun 覆盖回 COMPLETED
            if (!entry.complete(result)) {
                log.warn("AI_MEM run 已终态化，迟到的成功结果被丢弃 runId={}",
                        entry.getRequest().getAnalysisRunId());
                return null;
            }
            analysisRunService.complete(result);
            return null;
        } catch (AiMemRunAbortedException e) {
            finalizeFailure(entry, abortState(e.getCode()), e.getCode(), e.getMessage());
            return e;
        } catch (Throwable t) {
            Throwable cause = t instanceof Exception ? t : new RuntimeException(t);
            if (entry.isCancelled()) {
                finalizeFailure(entry, AnalysisState.CANCELLED,
                        ErrorCode.AI_MEM_CANCELLED.getCode(),
                        "AI 技能引擎 run 已取消（中断于: " + cause.getMessage() + "）");
            } else if (entry.isPastDeadline()) {
                finalizeFailure(entry, AnalysisState.TIMEOUT,
                        ErrorCode.AI_MEM_RUN_TIMEOUT.getCode(),
                        "AI 技能引擎 run 超过时间预算（中断于: " + cause.getMessage() + "）");
            } else if (shuttingDown) {
                finalizeFailure(entry, AnalysisState.FAILED, CODE_SHUTDOWN_INTERRUPTED,
                        CODE_SHUTDOWN_INTERRUPTED + ": " + cause.getMessage());
            } else {
                finalizeFailure(entry, AnalysisState.FAILED, null,
                        cause.getMessage() != null ? cause.getMessage() : cause.getClass().getSimpleName());
            }
            return cause;
        }
    }

    private AnalysisResult executeAudit(RunEntry entry) throws Exception {
        AnalysisRequest request = entry.getRequest();
        AiMemRunContext context = entry.getContext();
        long start = System.currentTimeMillis();
        ScanProgressReporter reporter = request.getScanExecutionContext() != null
                ? request.getScanExecutionContext().getProgressReporter() : null;
        if (reporter != null) {
            reporter.update(12, ScanStage.AI_AUDIT, "Pi Agent 加载 skill 目录并审计源码...");
        }
        Path artifactPath = resolveArtifactPath(request);
        List<UnifiedFinding> findings;
        String effectiveEngine = engineCode();
        String degraded = null;
        Map<String, Object> auditSummary = null;
        List<AnalysisWarning> warnings = null;
        if (cliAuditor.enabled()) {
            if (aiMemWorkerClient != null && aiMemWorkerClient.remoteAvailable()) {
                // S4-4a：CLI 承载下沉 ai-audit-worker；失败回落 JVM 内 CLI 并显式标注
                try {
                    String payload = aiMemWorkerClient.executeCliRemotely(request, artifactPath,
                            playbookContent(), context);
                    findings = AiMemFindingParser.parse(payload, properties.getMaxFindings());
                    effectiveEngine = engineCode() + "+CLI_WORKER";
                } catch (AiMemRunAbortedException aborted) {
                    // 取消/预算中止不是 worker 故障：直通终态化，禁止触发 fallback
                    throw aborted;
                } catch (Exception workerError) {
                    if (!aiMemWorkerClient.isFallbackToInjvm()) {
                        throw workerError instanceof IOException ? (IOException) workerError
                                : new IOException("AI_MEM CLI worker 失败: " + workerError.getMessage(), workerError);
                    }
                    log.warn("AI_MEM CLI worker 执行失败，回落 JVM 内 CLI runId={} reason={}",
                            request.getAnalysisRunId(), workerError.getMessage());
                    degraded = "AI_MEM_WORKER_FALLBACK";
                    warnings = Collections.singletonList(AnalysisWarning.builder()
                            .code("AI_MEM_WORKER_FALLBACK")
                            .message("ai-audit worker 执行失败，已回落 JVM 内 CLI: " + workerError.getMessage())
                            .stage("AI_AUDIT")
                            .severity("WARN")
                            .build());
                    findings = cliAuditor.run(request, artifactPath, materializePlaybook(), context);
                    effectiveEngine = engineCode() + "+CLI";
                }
            } else {
                findings = cliAuditor.run(request, artifactPath, materializePlaybook(), context);
                effectiveEngine = engineCode() + "+CLI";
            }
        } else {
            AiMemAuditOutcome outcome = llmAuditor.run(request, artifactPath, context);
            findings = outcome.getFindings();
            degraded = outcome.getDegradedReason();
            auditSummary = outcome.getAuditSummary();
            // TODO-160/INV-A2：预算硬绑定——运行期预算触顶强制 PARTIAL + bound{reason, 界}，
            // 压过模型自报 COMPLETE；模型自报 PARTIAL 缺 bound 时补 MODEL_SELF_PARTIAL/触顶原因。
            // 触顶口径与 context.checkAbort() 一致（used > limit），临界（恰好用满）允许 COMPLETE。
            AuditSummaryBudgetBinder.BindResult bound = AuditSummaryBudgetBinder.bind(
                    auditSummary, budgetUsage(context, outcome.getTurnsUsed()));
            auditSummary = bound.summary;
            if (bound.exhaustionReason != null) {
                String budgetDegraded = "AI_MEM_BUDGET_" + bound.exhaustionReason;
                degraded = StringUtils.hasText(degraded) ? degraded : budgetDegraded;
            }
            if (!AuditSummaryValidator.isComplete(auditSummary)) {
                degraded = StringUtils.hasText(degraded) ? degraded : "AI_MEM_COVERAGE_PARTIAL";
                warnings = new ArrayList<AnalysisWarning>();
                warnings.add(AnalysisWarning.builder()
                        .code(auditSummary == null ? "AI_MEM_COVERAGE_MISSING" : "AI_MEM_COVERAGE_PARTIAL")
                        .message(auditSummary == null
                                ? "AI 技能引擎未提交覆盖摘要，结果不能视为全量审计"
                                : "AI 技能引擎提交了未闭合的文件/入口/分支/Sink 覆盖摘要，结果不能视为全量审计")
                        .stage("AI_AUDIT")
                        .severity("WARN")
                        .details(auditSummary)
                        .build());
            }
        }
        if (findings == null) {
            findings = Collections.emptyList();
        }
        // A machine-readable coverage handoff is required before this engine
        // may claim COMPLETE.  Legacy CLI/agent results remain usable, but are
        // explicitly surfaced as PARTIAL so a clean-looking output cannot be
        // mistaken for an exhaustive audit.
        boolean coverageComplete = auditSummary != null && AuditSummaryValidator.isComplete(auditSummary);
        AnalysisResult result = AnalysisResult.builder()
                .analysisRunId(request.getAnalysisRunId())
                .state(AnalysisState.COMPLETED)
                .completeness(coverageComplete ? AnalysisCompleteness.COMPLETE : AnalysisCompleteness.PARTIAL)
                .engine(engineCode())
                .requestedEngine(engineCode())
                .effectiveEngine(effectiveEngine)
                .analyzerVersion("ai-mem-playbook/1")
                .modelPackVersion("security-audit")
                .profile(request.getProfile())
                .auditSummary(auditSummary)
                .findings(findings)
                .legacyRuleResults(Collections.<Long, List<Map<String, Object>>>emptyMap())
                .degradedReason(degraded)
                .warnings(warnings)
                .metrics(AnalysisMetrics.builder()
                        .elapsedMs(System.currentTimeMillis() - start)
                        .candidateFindingCount(findings.size())
                        .build())
                .build();
        result.getMetrics().setStageMetrics(tokenStageMetrics(context));
        // 落库前最后一道闸：run 已被取消/超时/看门狗终态化时，findings 不再写入（终态与数据一致）
        if (entry.isTerminal()) {
            log.warn("AI_MEM run 已终态化，跳过 findings 落库 runId={}", request.getAnalysisRunId());
            return result;
        }
        context.checkAbort();
        int persisted = findingPersistenceService.persist(request, result);
        result.getMetrics().setPersistedFindingCount(persisted);
        // A clean result has no rows to persist; some legacy persistence adapters return
        // their batch counter even for an empty result.  For actual findings, any mismatch
        // is a completeness failure and must never be reported as COMPLETE.
        if (!findings.isEmpty() && persisted != findings.size()) {
            result.getMetrics().setPersistenceFailureCount(Math.max(0, findings.size() - persisted));
            throw new IllegalStateException("AI_MEM findings persistence incomplete: persisted="
                    + persisted + " expected=" + findings.size());
        }
        if (reporter != null) {
            reporter.update(88, ScanStage.AI_AUDIT,
                    "AI 技能引擎完成，候选 " + findings.size() + " 条");
        }
        return result;
    }

    private Map<String, Object> tokenStageMetrics(AiMemRunContext context) {
        Map<String, Object> metrics = new LinkedHashMap<String, Object>();
        metrics.put("promptTokens", context.getPromptTokens());
        metrics.put("completionTokens", context.getCompletionTokens());
        metrics.put("totalTokens", context.totalTokens());
        metrics.put("tokensUnknown", context.isTokensUnknown());
        metrics.put("maxTokensPerRun", context.getMaxTokensTotal());
        return metrics;
    }

    /**
     * 预算用量快照（TODO-160 覆盖声明绑定）：token/时间取运行期硬闸（run context），
     * 文件数/轮次取引擎配置与 Agent 透传（一次性 prompt 路径 turnsUsed=null，不判 BUDGET_TURNS）。
     */
    private AuditSummaryBudgetBinder.BudgetUsage budgetUsage(AiMemRunContext context, Integer turnsUsed) {
        return new AuditSummaryBudgetBinder.BudgetUsage(
                context.getMaxTokensTotal(),
                context.totalTokens(),
                context.isTokensUnknown(),
                context.getDeadlineMillis(),
                System.currentTimeMillis(),
                properties.getMaxFiles(),
                turnsUsed,
                turnsUsed != null ? properties.getAgentMaxTurns() : null);
    }

    /** 看门狗：run 时间预算强制 + 中断失联兜底 + 终态 TTL 淘汰 + 容量上限。 */
    void watchdogTick() {
        long now = System.currentTimeMillis();
        for (RunEntry entry : runs.values()) {
            if (!entry.isTerminal()) {
                if (entry.isPastDeadline()) {
                    entry.markTimedOut();
                    java.util.concurrent.Future<?> future = entry.getFuture();
                    if (future != null) {
                        future.cancel(true);
                    }
                    // 中断后线程卡在不可中断 IO 的兜底：宽限期后强制终态化
                    if (entry.getAbortIssuedAt() > 0
                            && now - entry.getAbortIssuedAt() > FORCE_FINALIZE_GRACE_MILLIS) {
                        finalizeFailure(entry, AnalysisState.TIMEOUT,
                                ErrorCode.AI_MEM_RUN_TIMEOUT.getCode(),
                                "AI 技能引擎 run 超过时间预算，执行线程未响应中断，已强制终态化");
                    }
                }
            }
        }
        evictExpiredTerminal(now);
        trimTerminalCapacity();
    }

    private void evictExpiredTerminal(long now) {
        long ttlMillis = properties.getResultTtlSeconds() * 1000L;
        for (RunEntry entry : runs.values()) {
            if (entry.isTerminal() && entry.getTerminalAt() > 0
                    && now - entry.getTerminalAt() > ttlMillis) {
                runs.remove(entry.getRequest().getAnalysisRunId(), entry);
            }
        }
    }

    private void trimTerminalCapacity() {
        List<RunEntry> terminal = new ArrayList<RunEntry>();
        for (RunEntry entry : runs.values()) {
            if (entry.isTerminal()) {
                terminal.add(entry);
            }
        }
        if (terminal.size() <= properties.getMaxCompletedResults()) {
            return;
        }
        Collections.sort(terminal, new Comparator<RunEntry>() {
            @Override
            public int compare(RunEntry a, RunEntry b) {
                return Long.compare(a.getTerminalAt(), b.getTerminalAt());
            }
        });
        int overflow = terminal.size() - properties.getMaxCompletedResults();
        for (int i = 0; i < overflow; i++) {
            RunEntry victim = terminal.get(i);
            runs.remove(victim.getRequest().getAnalysisRunId(), victim);
        }
    }

    /** 终态写入（首个写入者胜出，后续 finalize 静默丢弃）。 */
    private void finalizeFailure(RunEntry entry, AnalysisState state, String code, String message) {
        if (!entry.finalizeFailure(state, code, message)) {
            return;
        }
        AnalysisRequest request = entry.getRequest();
        if (state == AnalysisState.CANCELLED) {
            analysisRunService.cancel(request, engineCode(), message);
        } else if (state == AnalysisState.TIMEOUT) {
            analysisRunService.timeout(request, engineCode(), message);
        } else {
            analysisRunService.fail(request, engineCode(), new IOException(
                    (code != null ? code + ": " : "") + (message != null ? message : "AI 技能引擎失败")));
        }
    }

    private static AnalysisState abortState(String code) {
        if (ErrorCode.AI_MEM_CANCELLED.getCode().equals(code)) {
            return AnalysisState.CANCELLED;
        }
        if (ErrorCode.AI_MEM_RUN_TIMEOUT.getCode().equals(code)
                || ErrorCode.AI_MEM_TOKEN_BUDGET_EXCEEDED.getCode().equals(code)) {
            return AnalysisState.TIMEOUT;
        }
        return AnalysisState.FAILED;
    }

    private static void rethrow(Throwable failure) throws IOException {
        if (failure instanceof IOException) {
            throw (IOException) failure;
        }
        if (failure instanceof RuntimeException) {
            throw (RuntimeException) failure;
        }
        if (failure instanceof Error) {
            throw (Error) failure;
        }
        throw new IOException("AI 技能引擎失败: " + failure.getMessage(), failure);
    }

    private static AnalysisState mapRunStatus(AnalysisRun.RunStatus status) {
        if (status == null) {
            return AnalysisState.QUEUED;
        }
        switch (status) {
            case COMPLETED:
                return AnalysisState.COMPLETED;
            case FAILED:
                return AnalysisState.FAILED;
            case CANCELLED:
                return AnalysisState.CANCELLED;
            case TIMEOUT:
                return AnalysisState.TIMEOUT;
            case RUNNING:
                return AnalysisState.RUNNING;
            case QUEUED:
            default:
                return AnalysisState.QUEUED;
        }
    }

    private static Map<String, Object> parseAuditSummary(String json) {
        if (!StringUtils.hasText(json)) {
            return null;
        }
        try {
            return AnalysisRunService.redactPrivateCheckpoint(AUDIT_SUMMARY_MAPPER.readValue(json,
                    new TypeReference<Map<String, Object>>() { }));
        } catch (Exception ignored) {
            return null;
        }
    }

    private void validateRequest(AnalysisRequest request) {
        if (request == null || !StringUtils.hasText(request.getAnalysisRunId())) {
            throw new IllegalArgumentException("AI 技能引擎请求缺少 analysisRunId");
        }
    }

    private Path resolveArtifactPath(AnalysisRequest request) {
        ScanExecutionContext ctx = request.getScanExecutionContext();
        String raw = request.getArtifactPath();
        if (!StringUtils.hasText(raw) && ctx != null) {
            raw = ctx.getArtifactPath();
        }
        if (!StringUtils.hasText(raw)) {
            throw new IllegalArgumentException("AI 技能引擎缺少制品路径");
        }
        Path path = Paths.get(raw);
        if (!path.isAbsolute() && ctx != null && StringUtils.hasText(ctx.getArtifactPath())) {
            path = Paths.get(ctx.getArtifactPath());
        }
        return path.toAbsolutePath().normalize();
    }

    private Path materializePlaybook() throws IOException {
        Path temp = Files.createTempFile("ai-mem-playbook-", ".md");
        ClassPathResource resource = new ClassPathResource("ai-audit-engine/playbook.md");
        if (resource.exists()) {
            Files.copy(resource.getInputStream(), temp, StandardCopyOption.REPLACE_EXISTING);
        }
        temp.toFile().deleteOnExit();
        return temp;
    }

    /** playbook 正文（内联下发 ai-audit-worker，S4-4a）；classpath 缺失时为空串。 */
    private String playbookContent() throws IOException {
        ClassPathResource resource = new ClassPathResource("ai-audit-engine/playbook.md");
        if (!resource.exists()) {
            return "";
        }
        return org.springframework.util.StreamUtils.copyToString(resource.getInputStream(),
                java.nio.charset.StandardCharsets.UTF_8);
    }

    /** 单个 run 的内存执行态（终态字段的首写胜出语义由 finalize 保证）。 */
    static final class RunEntry {
        private final AnalysisRequest request;
        private final AiMemRunContext context;
        private final long deadlineMillis;
        private volatile java.util.concurrent.Future<?> future;
        private volatile AnalysisState state = AnalysisState.QUEUED;
        private volatile AnalysisResult result;
        private volatile boolean terminal;
        private volatile long terminalAt;
        private volatile String failureCode;
        private volatile String failureMessage;
        private final AtomicLong abortIssuedAt = new AtomicLong(0);

        RunEntry(AnalysisRequest request, long deadlineMillis, long maxTokensTotal) {
            this.request = request;
            this.deadlineMillis = deadlineMillis;
            this.context = new AiMemRunContext(deadlineMillis, maxTokensTotal);
        }

        AnalysisRequest getRequest() {
            return request;
        }

        AiMemRunContext getContext() {
            return context;
        }

        java.util.concurrent.Future<?> getFuture() {
            return future;
        }

        AnalysisState getState() {
            return state;
        }

        void setState(AnalysisState state) {
            this.state = state;
        }

        AnalysisResult getResult() {
            return result;
        }

        boolean isTerminal() {
            return terminal;
        }

        long getTerminalAt() {
            return terminalAt;
        }

        String getFailureCode() {
            return failureCode;
        }

        String getFailureMessage() {
            return failureMessage;
        }

        long getAbortIssuedAt() {
            return abortIssuedAt.get();
        }

        boolean isCancelled() {
            return context != null && context.isCancelled();
        }

        boolean isPastDeadline() {
            return deadlineMillis > 0 && System.currentTimeMillis() > deadlineMillis;
        }

        void markCancelled() {
            if (context != null) {
                context.markCancelled();
            }
            abortIssuedAt.compareAndSet(0, System.currentTimeMillis());
        }

        void markTimedOut() {
            abortIssuedAt.compareAndSet(0, System.currentTimeMillis());
        }

        synchronized boolean complete(AnalysisResult value) {
            if (terminal) {
                return false;
            }
            this.result = value;
            this.state = AnalysisState.COMPLETED;
            this.terminal = true;
            this.terminalAt = System.currentTimeMillis();
            return true;
        }

        synchronized boolean finalizeFailure(AnalysisState finalState, String code, String message) {
            if (terminal) {
                return false;
            }
            this.state = finalState;
            this.failureCode = code;
            this.failureMessage = message;
            this.terminal = true;
            this.terminalAt = System.currentTimeMillis();
            return true;
        }
    }
}
