package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.audit.SastRuleNeo4jEngine;
import com.codeaudit.code_audit_backend.audit.SastRuleExecutionResult;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
@RequiredArgsConstructor
public class InternalFastStaticAnalysisEngine implements StaticAnalysisEngine {

    private final SastRuleNeo4jEngine sastRuleNeo4jEngine;
    private final AnalysisRunService analysisRunService;
    private final Map<String, AnalysisResult> completedResults = new ConcurrentHashMap<String, AnalysisResult>();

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
                .frameworkModels(true)
                .evidencePath(true)
                .cancellation(false)
                .legacyNeo4jTaint(true)
                .requiresSastPermit(true)
                .build();
    }

    @Override
    public AnalysisHandle submit(AnalysisRequest request) throws IOException {
        long start = System.currentTimeMillis();
        validateRequest(request);
        analysisRunService.start(request, engineCode());
        try {
            SastRuleExecutionResult execution = sastRuleNeo4jEngine.executeForTaskDetailed(
                    request.getScanExecutionContext(), request.getIncrementalScanPlan());
            AnalysisResult result = AnalysisResult.completed(
                    request.getAnalysisRunId(),
                    engineCode(),
                    request.getProfile(),
                    execution.getRuleResults(),
                    System.currentTimeMillis() - start);
            result.setCompleteness(execution.getCompleteness());
            result.setAnalyzerVersion("internal-default/1");
            result.setModelPackVersion(String.valueOf(execution.getStageMetrics().get("ruleSetVersion")));
            result.setFindings(execution.getFindings());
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
            completedResults.put(request.getAnalysisRunId(), result);
            analysisRunService.complete(result);
            return AnalysisHandle.of(request.getAnalysisRunId(), engineCode(), AnalysisState.COMPLETED);
        } catch (Exception e) {
            analysisRunService.fail(request, engineCode(), e);
            if (e instanceof IOException) {
                throw (IOException) e;
            }
            if (e instanceof RuntimeException) {
                throw (RuntimeException) e;
            }
            throw new IOException("INTERNAL_FAST 分析失败: " + e.getMessage(), e);
        }
    }

    @Override
    public AnalysisStatus query(String analysisRunId) {
        AnalysisResult result = completedResults.get(analysisRunId);
        return AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(engineCode())
                .state(result != null ? result.getState() : AnalysisState.QUEUED)
                .completeness(result != null ? result.getCompleteness() : null)
                .progressPercent(result != null ? 100 : 0)
                .stage(result != null ? "COMPLETED" : "QUEUED")
                .requestedEngine(result != null ? result.getRequestedEngine() : engineCode())
                .effectiveEngine(result != null ? result.getEffectiveEngine() : engineCode())
                .degradedReason(result != null ? result.getDegradedReason() : null)
                .metrics(result != null ? result.getMetrics() : null)
                .warnings(result != null ? result.getWarnings() : null)
                .build();
    }

    @Override
    public AnalysisResult collect(String analysisRunId) {
        AnalysisResult result = completedResults.get(analysisRunId);
        if (result == null) {
            throw new IllegalStateException("分析结果尚未完成或不存在: " + analysisRunId);
        }
        return result;
    }

    @Override
    public void cancel(String analysisRunId) {
        completedResults.remove(analysisRunId);
    }

    private void validateRequest(AnalysisRequest request) {
        if (request == null || request.getScanExecutionContext() == null) {
            throw new IllegalArgumentException("INTERNAL_FAST 分析请求缺少扫描上下文");
        }
    }
}
