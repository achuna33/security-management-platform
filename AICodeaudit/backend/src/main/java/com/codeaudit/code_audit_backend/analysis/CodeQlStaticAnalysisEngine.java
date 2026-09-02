package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.audit.codeql.CodeQlEngine;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
@RequiredArgsConstructor
public class CodeQlStaticAnalysisEngine implements StaticAnalysisEngine {

    private final CodeQlEngine codeQlEngine;
    private final AnalysisRunService analysisRunService;
    private final Map<String, AnalysisResult> completedResults = new ConcurrentHashMap<String, AnalysisResult>();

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
                .cancellation(false)
                .legacyNeo4jTaint(false)
                .externalProcess(true)
                .requiresSastPermit(false)
                .build();
    }

    @Override
    public AnalysisHandle submit(AnalysisRequest request) throws IOException {
        long start = System.currentTimeMillis();
        validateRequest(request);
        analysisRunService.start(request, engineCode());
        try {
            java.util.Map<Long, java.util.List<java.util.Map<String, Object>>> legacyResult =
                    codeQlEngine.executeForTask(request.getScanExecutionContext());
            AnalysisResult result = AnalysisResult.completed(
                    request.getAnalysisRunId(),
                    engineCode(),
                    request.getProfile(),
                    legacyResult,
                    System.currentTimeMillis() - start);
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
            throw new IOException("CODEQL 分析失败: " + e.getMessage(), e);
        }
    }

    @Override
    public AnalysisStatus query(String analysisRunId) {
        AnalysisResult result = completedResults.get(analysisRunId);
        return AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(engineCode())
                .state(result != null ? result.getState() : AnalysisState.QUEUED)
                .progressPercent(result != null ? 100 : 0)
                .stage(result != null ? "COMPLETED" : "QUEUED")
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
            throw new IllegalArgumentException("CODEQL 分析请求缺少扫描上下文");
        }
    }
}
