package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.csharp.CsharpCallGraphPersistenceService;
import com.codeaudit.code_audit_backend.analysis.csharp.CsharpFactMapper;
import com.codeaudit.code_audit_backend.analysis.csharp.CsharpFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.csharp.CsharpGraphCandidateService;
import com.codeaudit.code_audit_backend.analysis.worker.CsharpAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.CsharpWorkerProperties;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

@Component
@RequiredArgsConstructor
@Slf4j
public class CsharpStaticAnalysisEngine implements StaticAnalysisEngine {

    private final CsharpAnalysisWorkerClient workerClient;
    private final CsharpWorkerProperties workerProperties;
    private final CsharpFindingPersistenceService findingPersistenceService;
    private final CsharpCallGraphPersistenceService callGraphPersistenceService;
    private final CsharpGraphCandidateService graphCandidateService;
    private final AnalysisRunService analysisRunService;

    private final Map<String, AnalysisResult> completedResults = new ConcurrentHashMap<String, AnalysisResult>();

    @Override
    public String engineCode() {
        return AnalysisEngineCodes.CSHARP_SAST;
    }

    @Override
    public Set<String> engineCodes() {
        return new HashSet<String>(Arrays.asList(
                AnalysisEngineCodes.CSHARP_SAST,
                "csharp-sast",
                "csharp_sast",
                "C#内置引擎",
                "C# 内置引擎"
        ));
    }

    @Override
    public AnalysisCapabilities capabilities() {
        boolean worker = workerClient.localAvailable() || workerClient.remoteAvailable();
        return AnalysisCapabilities.builder()
                .languages(new HashSet<String>(Arrays.asList(LanguageCodes.CSHARP)))
                .analysisLevel("TYPE_AWARE")
                .sourceAnalysis(true)
                .bytecodeAnalysis(true)
                .mixedArtifactAnalysis(true)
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
            Long projectId = request.getProjectId();
            java.util.List<String> candidates = graphCandidateService.collectCandidateSinkMethods(projectId);
            request.setCandidateSinkMethods(candidates);
            java.util.List<String> enabledRules = graphCandidateService.enabledRuleCodesForScan();
            if (enabledRules != null && !enabledRules.isEmpty()
                    && (request.getRuleCodes() == null || request.getRuleCodes().isEmpty())) {
                request.setRuleCodes(enabledRules);
            }
            Map<String, Object> envelope;
            // 进度细化：worker 阻塞分析期间 ticker 桥接渐近估算进度（46→78 段此前零上报）
            ScanExecutionContext csharpCtx = request.getScanExecutionContext();
            try (com.codeaudit.code_audit_backend.scan.WorkerPhaseProgressBridge bridge =
                         com.codeaudit.code_audit_backend.scan.WorkerPhaseProgressBridge.startWithTicker(
                                 csharpCtx != null ? csharpCtx.getProgressReporter() : null, "CSHARP")) {
                if (workerClient.remoteAvailable()) {
                    try {
                        envelope = workerClient.analyzeRemote(request, artifact);
                    } catch (Exception remoteError) {
                        log.warn("[CSHARP_SAST] HTTP failed, try CLI analysisRunId={} reason={}",
                                request.getAnalysisRunId(), remoteError.getMessage());
                        if (!workerClient.localAvailable()) {
                            return failClosed(request, remoteError);
                        }
                        envelope = workerClient.analyze(artifact, request);
                    }
                } else if (workerClient.localAvailable()) {
                    envelope = workerClient.analyze(artifact, request);
                } else {
                    return failClosed(request, new IllegalStateException("C# Worker 未启用"));
                }
            }
            Map<String, Object> facts = CsharpFactMapper.extractFacts(envelope);
            AnalysisResult result = CsharpFactMapper.toResult(request.getAnalysisRunId(), facts);
            Map<String, Object> graph = callGraphPersistenceService.buildGraph(facts);
            // 多语言链证据 PR-3（C3）：routes 随项目图透传——WorkerChainEnvelopeBuilder
            // 用它做 finding 所属方法的路由精确匹配（action=Type.Method + 文件一致性）
            if (facts.get("routes") instanceof List && !((List<?>) facts.get("routes")).isEmpty()) {
                graph.put("routes", facts.get("routes"));
            }
            result.setCallGraph(graph);
            Map<String, Object> graphFacts = withAffectedFiles(facts, request.getChangedFiles());
            if (hasAffectedFiles(graphFacts)) {
                callGraphPersistenceService.persistIncremental(
                        request.getProjectId(), request.getAnalysisRunId(), graph, graphFacts);
            } else {
                callGraphPersistenceService.persist(request.getProjectId(), request.getAnalysisRunId(), graph);
            }
            findingPersistenceService.persist(request, result);
            // PR-6 观测面：运行级链证据摘要（有链率/物化链数/信封体积）
            findingPersistenceService.logChainEvidenceRunSummary(request.getAnalysisRunId());
            completedResults.put(request.getAnalysisRunId(), result);
            analysisRunService.complete(result);
            return new AnalysisHandle(request.getAnalysisRunId(), engineCode(), AnalysisState.COMPLETED,
                    engineCode(), engineCode(), null);
        } catch (Exception e) {
            return failClosed(request, e);
        }
    }

    private AnalysisHandle failClosed(AnalysisRequest request, Exception error) throws IOException {
        analysisRunService.fail(request, engineCode(),
                error instanceof Exception ? (Exception) error : new RuntimeException(error));
        throw error instanceof IOException ? (IOException) error : new IOException(error.getMessage(), error);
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
            throw new IllegalArgumentException("CSHARP_SAST 分析请求为空");
        }
        if (StringUtils.hasText(request.getLanguage()) && !LanguageCodes.isCsharp(request.getLanguage())) {
            throw new IllegalArgumentException("CSHARP_SAST 仅支持 C# 项目，当前语言: "
                    + LanguageCodes.displayName(request.getLanguage()));
        }
        if (!workerClient.localAvailable() && !workerClient.remoteAvailable()
                && !workerProperties.isFallbackToCompat()) {
            throw new IllegalStateException("C# Worker 未启用");
        }
    }

    private static boolean hasAffectedFiles(Map<String, Object> facts) {
        Object raw = facts == null ? null : facts.get("affectedFiles");
        if (!(raw instanceof Iterable)) {
            return false;
        }
        for (Object item : (Iterable<?>) raw) {
            if (item != null && StringUtils.hasText(String.valueOf(item))) {
                return true;
            }
        }
        return false;
    }

    private static Map<String, Object> withAffectedFiles(Map<String, Object> facts, java.util.List<String> changedFiles) {
        if (hasAffectedFiles(facts)) {
            return facts;
        }
        if (changedFiles == null || changedFiles.isEmpty()) {
            return facts;
        }
        java.util.HashMap<String, Object> copy = new java.util.HashMap<String, Object>();
        if (facts != null) {
            copy.putAll(facts);
        }
        copy.put("affectedFiles", changedFiles);
        return copy;
    }

    private Path resolveArtifactPath(AnalysisRequest request) {
        ScanExecutionContext ctx = request.getScanExecutionContext();
        String path = request.getArtifactPath();
        if (!StringUtils.hasText(path) && ctx != null) {
            path = ctx.getArtifactPath();
        }
        if (!StringUtils.hasText(path)) {
            throw new IllegalArgumentException("CSHARP_SAST 分析请求缺少制品路径");
        }
        Path artifactPath = Paths.get(path).normalize();
        if (!Files.exists(artifactPath)) {
            throw new IllegalArgumentException("CSHARP_SAST 制品路径不存在: " + artifactPath);
        }
        return artifactPath;
    }
}
