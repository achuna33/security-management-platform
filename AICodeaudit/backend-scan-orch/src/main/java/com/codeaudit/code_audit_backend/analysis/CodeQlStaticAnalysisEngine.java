package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.audit.codeql.CodeQlEngine;
import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.codeaudit.code_audit_backend.scan.ScanCancelledException;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.Arrays;
import java.util.HashSet;

@Component
@RequiredArgsConstructor
public class CodeQlStaticAnalysisEngine implements StaticAnalysisEngine {

    private final CodeQlEngine codeQlEngine;
    private final AnalysisRunService analysisRunService;
    private final AnalysisResultRetentionCache completedResults = new AnalysisResultRetentionCache();
    private final AnalysisCancellationRegistry cancellations = new AnalysisCancellationRegistry();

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
                .pointsTo(true)
                .contextSensitive(true)
                .fieldSensitive(true)
                .flowSensitive(true)
                .incremental(false)
                .frameworkModels(true)
                .evidencePath(true)
                .cancellation(true)
                .legacyNeo4jTaint(false)
                .externalProcess(true)
                .requiresSastPermit(false)
                .build();
    }

    @Override
    public AnalysisHandle submit(AnalysisRequest request) throws IOException {
        long start = System.currentTimeMillis();
        validateRequest(request);
        String runId = request.getAnalysisRunId();
        analysisRunService.start(request, engineCode());
        cancellations.begin(runId);
        try {
            if (cancellations.isCancelled(runId)) {
                throw new ScanCancelledException("CODEQL 分析运行已取消: " + runId);
            }
            java.util.Map<Long, java.util.List<java.util.Map<String, Object>>> legacyResult =
                    codeQlEngine.executeForTask(request.getScanExecutionContext());
            if (cancellations.isCancelled(runId)) {
                throw new ScanCancelledException("CODEQL 分析运行已取消: " + runId);
            }
            AnalysisResult result = AnalysisResult.completed(
                    request.getAnalysisRunId(),
                    engineCode(),
                    request.getProfile(),
                    legacyResult,
                    System.currentTimeMillis() - start);
            completedResults.put(runId, result);
            analysisRunService.complete(result);
            return AnalysisHandle.of(request.getAnalysisRunId(), engineCode(), AnalysisState.COMPLETED);
        } catch (ScanCancelledException cancelled) {
            completedResults.remove(runId);
            analysisRunService.cancel(request, engineCode(), cancelled.getMessage());
            throw cancelled;
        } catch (Exception e) {
            if (cancellations.isCancelled(runId)) {
                completedResults.remove(runId);
                analysisRunService.cancel(request, engineCode(), e.getMessage());
                throw new ScanCancelledException("CODEQL 分析运行已取消: " + runId);
            }
            analysisRunService.fail(request, engineCode(), e);
            if (e instanceof IOException) {
                throw (IOException) e;
            }
            if (e instanceof RuntimeException) {
                throw (RuntimeException) e;
            }
            throw new IOException("CODEQL 分析失败: " + e.getMessage(), e);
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
                .progressPercent(result != null && result.getState() == AnalysisState.COMPLETED ? 100 : 0)
                .stage(result != null ? String.valueOf(result.getState()) : "QUEUED")
                .requestedEngine(result != null ? result.getRequestedEngine() : engineCode())
                .effectiveEngine(result != null ? result.getEffectiveEngine() : engineCode())
                .degradedReason(result != null ? result.getDegradedReason() : null)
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

    private void validateRequest(AnalysisRequest request) {
        if (request == null || request.getScanExecutionContext() == null) {
            throw new IllegalArgumentException("CODEQL 分析请求缺少扫描上下文");
        }
    }
}
