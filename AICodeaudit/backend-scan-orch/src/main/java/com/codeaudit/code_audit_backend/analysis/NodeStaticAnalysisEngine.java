package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.node.NodeCallGraphPersistenceService;
import com.codeaudit.code_audit_backend.analysis.node.NodeGraphCandidateService;
import com.codeaudit.code_audit_backend.analysis.node.NodeLockfileHandoffService;
import com.codeaudit.code_audit_backend.analysis.node.NodeLockfileMapper;
import com.codeaudit.code_audit_backend.analysis.node.NodeCompatRegexDetector;
import com.codeaudit.code_audit_backend.analysis.node.NodeFactMapper;
import com.codeaudit.code_audit_backend.analysis.node.NodeFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.worker.NodeAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.NodeWorkerProperties;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

@Component
@RequiredArgsConstructor
@Slf4j
public class NodeStaticAnalysisEngine implements StaticAnalysisEngine {

    private final NodeAnalysisWorkerClient workerClient;
    private final NodeWorkerProperties workerProperties;
    private final NodeFindingPersistenceService findingPersistenceService;
    private final NodeCallGraphPersistenceService callGraphPersistenceService;
    private final NodeGraphCandidateService graphCandidateService;
    private final NodeLockfileHandoffService lockfileHandoffService;
    private final AnalysisRunService analysisRunService;

    private final Map<String, AnalysisResult> completedResults = new ConcurrentHashMap<String, AnalysisResult>();

    @Override
    public String engineCode() {
        return AnalysisEngineCodes.NODE_SAST;
    }

    @Override
    public Set<String> engineCodes() {
        return new HashSet<String>(Arrays.asList(
                AnalysisEngineCodes.NODE_SAST,
                "node-sast",
                "js-sast",
                "node内置引擎",
                "Node 内置引擎"
        ));
    }

    @Override
    public AnalysisCapabilities capabilities() {
        boolean worker = workerClient.localAvailable() || workerClient.remoteAvailable();
        log.info("[NODE_SAST] cli.scriptPathExists={} cli.nodeAvailable={} httpEnabled={}",
                StringUtils.hasText(workerProperties.getScriptPath()),
                workerClient.localAvailable(),
                workerProperties.isHttpEnabled());
        return AnalysisCapabilities.builder()
                .languages(new HashSet<String>(Arrays.asList(LanguageCodes.JAVASCRIPT)))
                .analysisLevel("AST_HEURISTIC")
                .sourceAnalysis(true)
                .bytecodeAnalysis(false)
                .mixedArtifactAnalysis(false)
                .callGraph(worker)
                .flowSensitive(worker)
                .incremental(true)
                // 无版本化框架模型包健康检查，不得静态宣称（对齐 INTERNAL_FAST / TODO-030 ENG-8）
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
                request.setMaxCallDepth(Integer.valueOf(NodeGraphCandidateService.DEEP_CALL_DEPTH));
            }
            Map<String, Object> envelope;
            // 进度细化：worker 阻塞分析期间 ticker 桥接渐近估算进度（46→78 段此前零上报）
            try (com.codeaudit.code_audit_backend.scan.WorkerPhaseProgressBridge bridge =
                         com.codeaudit.code_audit_backend.scan.WorkerPhaseProgressBridge.startWithTicker(
                                 ctx != null ? ctx.getProgressReporter() : null, "NODE")) {
                if (workerClient.remoteAvailable()) {
                    try {
                        envelope = workerClient.analyzeRemote(request, artifact);
                    } catch (Exception remoteError) {
                        log.warn("[NODE_SAST] HTTP failed, try CLI analysisRunId={} reason={}",
                                request.getAnalysisRunId(), remoteError.getMessage());
                        if (!workerClient.localAvailable()) {
                            return failOrCompat(request, remoteError);
                        }
                        envelope = workerClient.analyze(artifact, request);
                    }
                } else if (workerClient.localAvailable()) {
                    envelope = workerClient.analyze(artifact, request);
                } else {
                    return failOrCompat(request, new IllegalStateException("NODE Worker 未启用"));
                }
            }
            Map<String, Object> facts = NodeFactMapper.extractFacts(envelope);
            lockfileHandoffService.remember(request.getTaskId(), NodeLockfileMapper.fromFacts(facts));
            AnalysisResult result = NodeFactMapper.toResult(request.getAnalysisRunId(), facts);
            Map<String, Object> graph = callGraphPersistenceService.buildGraph(facts);
            // 多语言链证据 PR-4（N3）：routes 随项目图透传——WorkerChainEnvelopeBuilder
            // 用 handlerLogicalId 做 finding 链入口的精确匹配
            if (facts.get("routes") instanceof List && !((List<?>) facts.get("routes")).isEmpty()) {
                graph.put("routes", facts.get("routes"));
            }
            result.setCallGraph(graph);
            callGraphPersistenceService.persist(request.getProjectId(), request.getAnalysisRunId(), graph);
            findingPersistenceService.persist(request, result);
            // PR-6 观测面：运行级链证据摘要（有链率/物化链数/信封体积）
            findingPersistenceService.logChainEvidenceRunSummary(request.getAnalysisRunId());
            completedResults.put(request.getAnalysisRunId(), result);
            analysisRunService.complete(result);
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
            compatFindings = NodeCompatRegexDetector.scan(artifact);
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
                .degradedReason("NODE_SAST_COMPAT_FALLBACK")
                .findings(compatFindings)
                .callGraph(Collections.<String, Object>emptyMap())
                .warnings(Collections.singletonList(AnalysisWarning.builder()
                        .code("NODE_SAST_COMPAT_FALLBACK")
                        .message("frozen regex fallback; hit=false; no HIGH/PROVEN")
                        .severity("medium")
                        .build()))
                .build();
        completedResults.put(request.getAnalysisRunId(), result);
        analysisRunService.complete(result);
        return new AnalysisHandle(request.getAnalysisRunId(), engineCode(), AnalysisState.COMPLETED,
                engineCode(), engineCode(), "NODE_SAST_COMPAT_FALLBACK");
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
            throw new IllegalArgumentException("NODE_SAST 分析请求为空");
        }
        if (StringUtils.hasText(request.getLanguage()) && !LanguageCodes.isJavaScript(request.getLanguage())) {
            throw new IllegalArgumentException("NODE_SAST 仅支持 JavaScript 项目，当前语言: "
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
            throw new IllegalArgumentException("NODE_SAST 分析请求缺少制品路径");
        }
        Path artifactPath = Paths.get(path).normalize();
        if (!Files.exists(artifactPath)) {
            throw new IllegalArgumentException("NODE_SAST 制品路径不存在: " + artifactPath);
        }
        return artifactPath;
    }
}
