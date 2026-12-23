package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.python.PythonCallGraphPersistenceService;
import com.codeaudit.code_audit_backend.analysis.python.PythonCompatRegexDetector;
import com.codeaudit.code_audit_backend.analysis.python.PythonFactMapper;
import com.codeaudit.code_audit_backend.analysis.python.PythonFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.python.PythonGraphCandidateService;
import com.codeaudit.code_audit_backend.analysis.worker.PythonAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.PythonWorkerProperties;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * PYTHON_SAST 引擎：HTTP worker-v1 主链路 → CLI 兜底 → 冻结正则 compat 降级。
 * 结构对齐 NodeStaticAnalysisEngine（最简模板）。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class PythonStaticAnalysisEngine implements StaticAnalysisEngine {

    private final PythonAnalysisWorkerClient workerClient;
    private final PythonWorkerProperties workerProperties;
    private final PythonFindingPersistenceService findingPersistenceService;
    private final PythonCallGraphPersistenceService callGraphPersistenceService;
    private final PythonGraphCandidateService graphCandidateService;
    private final AnalysisRunService analysisRunService;

    private final Map<String, AnalysisResult> completedResults = new ConcurrentHashMap<String, AnalysisResult>();

    @Override
    public String engineCode() {
        return AnalysisEngineCodes.PYTHON_SAST;
    }

    @Override
    public Set<String> engineCodes() {
        return new HashSet<String>(Arrays.asList(
                AnalysisEngineCodes.PYTHON_SAST,
                "python-sast",
                "py-sast",
                "python内置引擎",
                "Python 内置引擎"
        ));
    }

    @Override
    public AnalysisCapabilities capabilities() {
        boolean worker = workerClient.localAvailable() || workerClient.remoteAvailable();
        log.info("[PYTHON_SAST] cli.scriptPathExists={} cli.localAvailable={} httpEnabled={}",
                StringUtils.hasText(workerProperties.getScriptPath()),
                workerClient.localAvailable(),
                workerProperties.isHttpEnabled());
        return AnalysisCapabilities.builder()
                .languages(new HashSet<String>(Arrays.asList(LanguageCodes.PYTHON)))
                .analysisLevel("AST_HEURISTIC")
                .sourceAnalysis(true)
                .bytecodeAnalysis(false)
                .mixedArtifactAnalysis(false)
                .callGraph(worker)
                // 显式声明而非依赖 builder 的缺省 false：与 Go / PHP 同口径——过程间污点跟踪 ≠ 指针 / 上下文 / 字段敏感
                .pointsTo(false)
                .contextSensitive(false)
                .fieldSensitive(false)
                .flowSensitive(worker)
                .incremental(true)
                .frameworkModels(false)
                .evidencePath(worker)
                .cancellation(workerClient.remoteAvailable())
                .legacyNeo4jTaint(false)
                .externalProcess(worker)
                .requiresSastPermit(true)
                .build();
    }

    @Override
    public AnalysisHandle submit(AnalysisRequest request) throws IOException {
        validateRequest(request);
        analysisRunService.start(request, engineCode());
        Path artifact = resolveArtifactPath(request);
        try {
            ScanExecutionContext ctx = request.getScanExecutionContext();
            List<String> candidateSinkMethods = graphCandidateService
                    .collectCandidateSinkMethods(ctx != null ? ctx.getProjectId() : request.getProjectId());
            request.setCandidateSinkMethods(candidateSinkMethods);
            if (candidateSinkMethods != null && !candidateSinkMethods.isEmpty()
                    && request.getMaxCallDepth() == null) {
                request.setMaxCallDepth(Integer.valueOf(PythonGraphCandidateService.DEEP_CALL_DEPTH));
            }
            Map<String, Object> envelope;
            // 进度细化：worker 阻塞分析期间 ticker 桥接渐近估算进度（46→78 段此前零上报）
            try (com.codeaudit.code_audit_backend.scan.WorkerPhaseProgressBridge bridge =
                         com.codeaudit.code_audit_backend.scan.WorkerPhaseProgressBridge.startWithTicker(
                                 ctx != null ? ctx.getProgressReporter() : null, "PYTHON")) {
                if (workerClient.remoteAvailable()) {
                    try {
                        envelope = workerClient.analyzeRemote(request, artifact);
                    } catch (Exception remoteError) {
                        log.warn("[PYTHON_SAST] HTTP failed, try CLI analysisRunId={} reason={}",
                                request.getAnalysisRunId(), remoteError.getMessage());
                        if (!workerClient.localAvailable()) {
                            return failOrCompat(request, remoteError);
                        }
                        envelope = workerClient.analyze(artifact, request);
                    }
                } else if (workerClient.localAvailable()) {
                    envelope = workerClient.analyze(artifact, request);
                } else {
                    return failOrCompat(request, new IllegalStateException("PYTHON Worker 未启用"));
                }
            }
            Map<String, Object> facts = PythonFactMapper.extractFacts(envelope);
            AnalysisResult result = PythonFactMapper.toResult(request.getAnalysisRunId(), facts);
            Map<String, Object> graph = callGraphPersistenceService.buildGraph(facts);
            // routes 随项目图透传——WorkerChainEnvelopeBuilder 用 handlerLogicalId 做 finding 链入口匹配
            if (facts.get("routes") instanceof List && !((List<?>) facts.get("routes")).isEmpty()) {
                graph.put("routes", facts.get("routes"));
            }
            Object framework = facts.get("project") instanceof Map
                    ? ((Map<?, ?>) facts.get("project")).get("framework") : null;
            result.setCallGraph(graph);
            callGraphPersistenceService.persist(request.getProjectId(), request.getAnalysisRunId(), graph);
            findingPersistenceService.persist(request, result);
            findingPersistenceService.logChainEvidenceRunSummary(request.getAnalysisRunId());
            completedResults.put(request.getAnalysisRunId(), result);
            analysisRunService.complete(result);
            log.info("[PYTHON_SAST] 分析完成 analysisRunId={} framework={} findings={}",
                    request.getAnalysisRunId(), framework, result.getFindings() == null ? 0 : result.getFindings().size());
            return new AnalysisHandle(request.getAnalysisRunId(), engineCode(), AnalysisState.COMPLETED,
                    engineCode(), engineCode(), null);
        } catch (Exception e) {
            return failOrCompat(request, e);
        }
    }

    private AnalysisHandle failOrCompat(AnalysisRequest request, Exception error) throws IOException {
        if (!workerProperties.isFallbackToCompat()) {
            analysisRunService.fail(request, engineCode(),
                    error instanceof Exception ? (Exception) error : new RuntimeException(error));
            throw error instanceof IOException ? (IOException) error : new IOException(error.getMessage(), error);
        }
        List<UnifiedFinding> compatFindings = Collections.emptyList();
        try {
            Path artifact = resolveArtifactPath(request);
            compatFindings = PythonCompatRegexDetector.scan(artifact);
        } catch (Exception ignored) {
            compatFindings = Collections.emptyList();
        }
        AnalysisResult result = AnalysisResult.builder()
                .analysisRunId(request.getAnalysisRunId())
                .state(AnalysisState.COMPLETED)
                .completeness(AnalysisCompleteness.PARTIAL)
                .engine(engineCode())
                .requestedEngine(engineCode())
                .effectiveEngine(engineCode())
                .degradedReason("PYTHON_SAST_COMPAT_FALLBACK")
                .findings(compatFindings)
                .callGraph(Collections.<String, Object>emptyMap())
                .warnings(Collections.singletonList(AnalysisWarning.builder()
                        .code("PYTHON_SAST_COMPAT_FALLBACK")
                        .message("frozen regex fallback; hit=false; no HIGH/PROVEN")
                        .severity("medium")
                        .build()))
                .build();
        completedResults.put(request.getAnalysisRunId(), result);
        analysisRunService.complete(result);
        return new AnalysisHandle(request.getAnalysisRunId(), engineCode(), AnalysisState.COMPLETED,
                engineCode(), engineCode(), "PYTHON_SAST_COMPAT_FALLBACK");
    }

    @Override
    public AnalysisStatus query(String analysisRunId) {
        AnalysisResult result = completedResults.get(analysisRunId);
        AnalysisState state = result == null ? AnalysisState.RUNNING : result.getState();
        return AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(engineCode())
                .state(state)
                .build();
    }

    @Override
    public AnalysisResult collect(String analysisRunId) {
        return completedResults.get(analysisRunId);
    }

    @Override
    public void cancel(String analysisRunId) {
        completedResults.remove(analysisRunId);
    }

    private void validateRequest(AnalysisRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("PYTHON_SAST 分析请求为空");
        }
        if (StringUtils.hasText(request.getLanguage()) && !LanguageCodes.isPython(request.getLanguage())) {
            throw new IllegalArgumentException("PYTHON_SAST 仅支持 Python 项目，当前语言: "
                    + LanguageCodes.displayName(request.getLanguage()));
        }
    }

    private Path resolveArtifactPath(AnalysisRequest request) {
        ScanExecutionContext ctx = request.getScanExecutionContext();
        String path = request.getArtifactPath();
        if (!StringUtils.hasText(path) && ctx != null) {
            path = ctx.getArtifactPath();
        }
        if (!StringUtils.hasText(path)) {
            throw new IllegalArgumentException("PYTHON_SAST 分析请求缺少制品路径");
        }
        Path artifactPath = Paths.get(path).normalize();
        if (!Files.exists(artifactPath)) {
            throw new IllegalArgumentException("PYTHON_SAST 制品路径不存在: " + artifactPath);
        }
        return artifactPath;
    }
}
