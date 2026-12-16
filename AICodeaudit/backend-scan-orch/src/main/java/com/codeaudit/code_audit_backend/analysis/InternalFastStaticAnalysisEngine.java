package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.framework.JavaFrameworkModelPackService;
import com.codeaudit.code_audit_backend.audit.SastRuleNeo4jEngine;
import com.codeaudit.code_audit_backend.audit.SastRuleExecutionResult;
import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.codeaudit.code_audit_backend.scan.ScanCancelledException;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.Arrays;
import java.util.HashSet;

@Component
public class InternalFastStaticAnalysisEngine implements StaticAnalysisEngine {

    private final SastRuleNeo4jEngine sastRuleNeo4jEngine;
    private final AnalysisRunService analysisRunService;
    private final JavaFrameworkModelPackService frameworkModelPackService;
    private final AnalysisResultRetentionCache completedResults = new AnalysisResultRetentionCache();
    private final AnalysisCancellationRegistry cancellations = new AnalysisCancellationRegistry();

    @Autowired
    public InternalFastStaticAnalysisEngine(SastRuleNeo4jEngine sastRuleNeo4jEngine,
                                            AnalysisRunService analysisRunService,
                                            JavaFrameworkModelPackService frameworkModelPackService) {
        this.sastRuleNeo4jEngine = sastRuleNeo4jEngine;
        this.analysisRunService = analysisRunService;
        this.frameworkModelPackService = frameworkModelPackService != null
                ? frameworkModelPackService
                : JavaFrameworkModelPackService.disabled();
    }

    @Override
    public String engineCode() {
        return AnalysisEngineCodes.INTERNAL_FAST;
    }

    @Override
    public java.util.Set<String> engineCodes() {
        return new HashSet<String>(Arrays.asList(
                AnalysisEngineCodes.INTERNAL,
                AnalysisEngineCodes.INTERNAL_FAST,
                "builtin",
                "内置引擎"
        ));
    }

    @Override
    public AnalysisCapabilities capabilities() {
        return AnalysisCapabilities.builder()
                .languages(new HashSet<String>(Arrays.asList("java")))
                .sourceAnalysis(true)
                .bytecodeAnalysis(true)
                .mixedArtifactAnalysis(true)
                .callGraph(true)
                .incremental(true)
                .frameworkModels(frameworkModelPackService.enabledAndHealthy())
                .evidencePath(true)
                .cancellation(true)
                .legacyNeo4jTaint(true)
                .requiresSastPermit(true)
                .build();
    }

    @Override
    public AnalysisHandle submit(AnalysisRequest request) throws IOException {
        long start = System.currentTimeMillis();
        validateRequest(request);
        String runId = request.getAnalysisRunId();
        analysisRunService.start(request, engineCode());
        cancellations.begin(runId);
        attachCancelReporter(request, runId);
        try {
            if (cancellations.isCancelled(runId)) {
                throw new ScanCancelledException("分析运行已取消: " + runId);
            }
            SastRuleExecutionResult execution = sastRuleNeo4jEngine.executeForTaskDetailed(
                    request.getScanExecutionContext(), request.getIncrementalScanPlan());
            if (cancellations.isCancelled(runId)) {
                throw new ScanCancelledException("分析运行已取消: " + runId);
            }
            AnalysisResult result = AnalysisResult.completed(
                    runId,
                    engineCode(),
                    request.getProfile(),
                    execution.getRuleResults(),
                    System.currentTimeMillis() - start);
            result.setCompleteness(execution.getCompleteness());
            result.setAnalyzerVersion("internal-default/1");
            result.setModelPackVersion(String.valueOf(execution.getStageMetrics().get("ruleSetVersion")));
            result.setFindings(execution.getFindings());
            // TODO-249：CPG 通道保留行索引显式带给后续的附加检测器阶段（跨通道折叠）
            result.setSinkRetainedIndex(execution.getSinkRetainedIndex());
            result.setWarnings(execution.getWarnings());
            result.getMetrics().setCandidateFindingCount(execution.getCandidateFindingCount());
            result.getMetrics().setPersistedFindingCount(execution.getPersistedFindingCount());
            result.getMetrics().setFailedRuleCount(execution.getFailedRuleCount());
            result.getMetrics().setTimedOutStageCount(execution.getTimedOutStageCount());
            result.getMetrics().setTruncatedResultCount(execution.getTruncatedResultCount());
            result.getMetrics().setPersistenceFailureCount(execution.getPersistenceFailureCount());
            result.getMetrics().setStageMetrics(execution.getStageMetrics());
            if (execution.getCompleteness() == AnalysisCompleteness.PARTIAL
                    && execution.getWarnings() != null
                    && !execution.getWarnings().isEmpty()) {
                result.setDegradedReason(execution.getWarnings().get(0).getMessage());
            }
            if (cancellations.isCancelled(runId)) {
                throw new ScanCancelledException("分析运行已取消: " + runId);
            }
            completedResults.put(runId, result);
            analysisRunService.complete(result);
            return AnalysisHandle.of(runId, engineCode(), AnalysisState.COMPLETED);
        } catch (ScanCancelledException cancelled) {
            completedResults.remove(runId);
            analysisRunService.cancel(request, engineCode(), cancelled.getMessage());
            throw cancelled;
        } catch (Exception e) {
            if (cancellations.isCancelled(runId)) {
                completedResults.remove(runId);
                analysisRunService.cancel(request, engineCode(), e.getMessage());
                throw new ScanCancelledException("分析运行已取消: " + runId);
            }
            analysisRunService.fail(request, engineCode(), e);
            if (e instanceof IOException) {
                throw (IOException) e;
            }
            if (e instanceof RuntimeException) {
                throw (RuntimeException) e;
            }
            throw new IOException("INTERNAL_FAST 分析失败: " + e.getMessage(), e);
        } finally {
            cancellations.end(runId);
        }
    }

    @Override
    public AnalysisStatus query(String analysisRunId) {
        AnalysisResult result = resolveResult(analysisRunId);
        return AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(engineCode())
                .state(result != null ? result.getState() : AnalysisState.QUEUED)
                .completeness(result != null ? result.getCompleteness() : null)
                .progressPercent(result != null && result.getState() == AnalysisState.COMPLETED ? 100 : 0)
                .stage(result != null ? String.valueOf(result.getState()) : "QUEUED")
                .requestedEngine(result != null ? result.getRequestedEngine() : engineCode())
                .effectiveEngine(result != null ? result.getEffectiveEngine() : engineCode())
                .degradedReason(result != null ? result.getDegradedReason() : null)
                .metrics(result != null ? result.getMetrics() : null)
                .warnings(result != null ? result.getWarnings() : null)
                .build();
    }

    @Override
    public AnalysisResult collect(String analysisRunId) {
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

    private void attachCancelReporter(AnalysisRequest request, String runId) {
        ScanExecutionContext context = request.getScanExecutionContext();
        if (context == null) {
            return;
        }
        request.setScanExecutionContext(context.toBuilder()
                .progressReporter(new EngineCancelProgressReporter(
                        context.getProgressReporter(), runId, cancellations))
                .build());
    }

    private void validateRequest(AnalysisRequest request) {
        if (request == null || request.getScanExecutionContext() == null) {
            throw new IllegalArgumentException("INTERNAL_FAST 分析请求缺少扫描上下文");
        }
    }
}
