package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.audit.codeql.CodeQlEngine;
import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.codeaudit.code_audit_backend.scan.ScanCancelledException;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.ReentrantLock;

/**
 * CodeQL 引擎（CQL-2）：submit 立即返回 RUNNING，分析在 {@link ScanStageExecutorService.Stage#SAST_RULE} 上执行。
 */
@Component
@Slf4j
public class CodeQlStaticAnalysisEngine implements StaticAnalysisEngine {

    private static final long COLLECT_TIMEOUT_HOURS = 2L;

    private final CodeQlEngine codeQlEngine;
    private final AnalysisRunService analysisRunService;
    private final ScanStageExecutorService scanStageExecutorService;
    private final AnalysisResultRetentionCache completedResults = new AnalysisResultRetentionCache();
    private final AnalysisCancellationRegistry cancellations = new AnalysisCancellationRegistry();
    private final ConcurrentHashMap<String, Future<?>> jobs = new ConcurrentHashMap<String, Future<?>>();
    private final ConcurrentHashMap<Long, ReentrantLock> projectLocks = new ConcurrentHashMap<Long, ReentrantLock>();

    public CodeQlStaticAnalysisEngine(CodeQlEngine codeQlEngine,
                                      AnalysisRunService analysisRunService,
                                      ScanStageExecutorService scanStageExecutorService) {
        this.codeQlEngine = codeQlEngine;
        this.analysisRunService = analysisRunService;
        this.scanStageExecutorService = scanStageExecutorService;
    }

    @Override
    public String engineCode() {
        return AnalysisEngineCodes.CODEQL;
    }

    @Override
    public java.util.Set<String> engineCodes() {
        return new HashSet<String>(Arrays.asList(AnalysisEngineCodes.CODEQL, "codeql"));
    }

    @Override
    public AnalysisCapabilities capabilities() {
        return AnalysisCapabilities.builder()
                .languages(new HashSet<String>(Arrays.asList("java", "go")))
                .sourceAnalysis(true)
                .bytecodeAnalysis(true)
                .mixedArtifactAnalysis(true)
                .callGraph(false)
                .pointsTo(false)
                .contextSensitive(false)
                .fieldSensitive(false)
                .flowSensitive(true)
                .incremental(false)
                .frameworkModels(false)
                .evidencePath(true)
                .cancellation(true)
                .legacyNeo4jTaint(false)
                .externalProcess(true)
                .requiresSastPermit(true)
                .build();
    }

    @Override
    public AnalysisHandle submit(AnalysisRequest request) throws IOException {
        validateRequest(request);
        final String runId = request.getAnalysisRunId();
        // 提交前取消防御（异步化补齐）：cancel 先于 submit 到达时不得启动新执行——
        // registry 的 putIfAbsent 保标志，但任务体检查在 begin 之后，入口显式拦截
        if (cancellations.isCancelled(runId)) {
            cancellations.end(runId);
            analysisRunService.cancel(request, engineCode(), "提交前已取消");
            throw new ScanCancelledException("CODEQL 分析运行已取消: " + runId);
        }
        analysisRunService.start(request, engineCode());
        cancellations.begin(runId);
        try {
            Future<?> job = scanStageExecutorService.submit(
                    ScanStageExecutorService.Stage.SAST_RULE,
                    () -> {
                        runCodeQl(request);
                        return null;
                    });
            jobs.put(runId, job);
            return AnalysisHandle.of(runId, engineCode(), AnalysisState.RUNNING);
        } catch (RejectedExecutionException rejected) {
            cancellations.end(runId);
            analysisRunService.fail(request, engineCode(), rejected);
            throw new IOException("CODEQL 分析队列繁忙: " + rejected.getMessage(), rejected);
        }
    }

    private void runCodeQl(AnalysisRequest request) {
        String runId = request.getAnalysisRunId();
        long start = System.currentTimeMillis();
        ReentrantLock projectLock = projectLock(request.getProjectId());
        boolean locked = projectLock != null && projectLock.tryLock();
        if (projectLock != null && !locked) {
            recordBusy(request, "项目 " + request.getProjectId() + " 已有 CodeQL 扫描在执行");
            cancellations.end(runId);
            return;
        }
        try {
            if (cancellations.isCancelled(runId)) {
                throw new ScanCancelledException("CODEQL 分析运行已取消: " + runId);
            }
            Map<Long, java.util.List<Map<String, Object>>> legacyResult =
                    codeQlEngine.executeForTask(request.getScanExecutionContext());
            if (cancellations.isCancelled(runId)) {
                throw new ScanCancelledException("CODEQL 分析运行已取消: " + runId);
            }
            AnalysisResult result = AnalysisResult.completed(
                    runId,
                    engineCode(),
                    request.getProfile(),
                    legacyResult,
                    System.currentTimeMillis() - start);
            completedResults.put(runId, result);
            analysisRunService.complete(result);
        } catch (ScanCancelledException cancelled) {
            completedResults.remove(runId);
            analysisRunService.cancel(request, engineCode(), cancelled.getMessage());
        } catch (Exception e) {
            if (cancellations.isCancelled(runId)) {
                completedResults.remove(runId);
                analysisRunService.cancel(request, engineCode(), e.getMessage());
                return;
            }
            analysisRunService.fail(request, engineCode(), e);
            log.warn("[CODEQL] async run failed analysisRunId={} reason={}", runId, e.getMessage());
        } finally {
            if (locked) {
                projectLock.unlock();
            }
            cancellations.end(runId);
        }
    }

    private ReentrantLock projectLock(Long projectId) {
        if (projectId == null) {
            return null;
        }
        return projectLocks.computeIfAbsent(projectId, ignored -> new ReentrantLock());
    }

    private void recordBusy(AnalysisRequest request, String message) {
        String runId = request.getAnalysisRunId();
        AnalysisResult failed = AnalysisResult.builder()
                .analysisRunId(runId)
                .state(AnalysisState.FAILED)
                .completeness(AnalysisCompleteness.FAILED)
                .engine(engineCode())
                .requestedEngine(engineCode())
                .effectiveEngine(engineCode())
                .degradedReason(message)
                .build();
        completedResults.put(runId, failed);
        analysisRunService.fail(request, engineCode(), new IllegalStateException(message));
        log.warn("[CODEQL] {}", message);
    }

    @Override
    public AnalysisStatus query(String analysisRunId) {
        AnalysisResult result = resolveResult(analysisRunId);
        boolean running = result == null && jobs.containsKey(analysisRunId);
        AnalysisState state = result != null
                ? result.getState()
                : (running ? AnalysisState.RUNNING : AnalysisState.QUEUED);
        return AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(engineCode())
                .state(state)
                .progressPercent(result != null && result.getState() == AnalysisState.COMPLETED ? 100 : 0)
                .stage(String.valueOf(state))
                .requestedEngine(result != null ? result.getRequestedEngine() : engineCode())
                .effectiveEngine(result != null ? result.getEffectiveEngine() : engineCode())
                .degradedReason(result != null ? result.getDegradedReason() : null)
                .build();
    }

    @Override
    public AnalysisResult collect(String analysisRunId) {
        Future<?> job = jobs.get(analysisRunId);
        if (job != null) {
            try {
                job.get(COLLECT_TIMEOUT_HOURS, TimeUnit.HOURS);
            } catch (TimeoutException timeout) {
                throw new IllegalStateException("CODEQL 分析超时: " + analysisRunId, timeout);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("CODEQL 分析被中断: " + analysisRunId, interrupted);
            } catch (ExecutionException ignored) {
                /* failure recorded via analysisRunService */
            }
        }
        AnalysisResult result = resolveResult(analysisRunId);
        if (result == null) {
            throw new IllegalStateException("分析结果尚未完成或不存在: " + analysisRunId);
        }
        if (result.getState() == AnalysisState.CANCELLED) {
            throw new IllegalStateException("分析运行已取消: " + analysisRunId);
        }
        return result;
    }

    @Override
    public void cancel(String analysisRunId) {
        cancellations.cancel(analysisRunId);
        Future<?> job = jobs.remove(analysisRunId);
        if (job != null) {
            job.cancel(true);
        }
        completedResults.remove(analysisRunId);
    }

    private AnalysisResult resolveResult(String analysisRunId) {
        AnalysisResult cached = completedResults.get(analysisRunId);
        if (cached != null) {
            return cached;
        }
        AnalysisRun run = analysisRunService.find(analysisRunId).orElse(null);
        return analysisRunService.toResult(run);
    }

    private void validateRequest(AnalysisRequest request) {
        if (request == null || request.getScanExecutionContext() == null) {
            throw new IllegalArgumentException("CODEQL 分析请求缺少扫描上下文");
        }
        String language = request.getLanguage();
        if (language == null && request.getScanExecutionContext() != null) {
            language = request.getScanExecutionContext().getLanguage();
        }
        if (language != null
                && !LanguageCodes.isGo(language)
                && !LanguageCodes.isJavaFamily(language)) {
            throw new IllegalArgumentException(
                    "CODEQL_CONFIG_INVALID: CodeQL 仅支持 java/go，当前 language=" + language);
        }
    }
}
