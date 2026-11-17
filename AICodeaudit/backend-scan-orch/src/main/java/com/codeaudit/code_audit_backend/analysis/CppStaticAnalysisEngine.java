package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.cpp.CppCallGraphPersistenceService;
import com.codeaudit.code_audit_backend.analysis.cpp.CppFactMapper;
import com.codeaudit.code_audit_backend.analysis.cpp.CppFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.cpp.CppGraphCandidateService;
import com.codeaudit.code_audit_backend.analysis.worker.CppAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.CppWorkerProperties;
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
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * CPP_SAST 引擎：HTTP worker-v1 主链路 → CLI 兜底；无 worker 时 fail-closed。
 * 结构对齐 PythonStaticAnalysisEngine（M0 无 compat 正则实现，fallbackToCompat 保持 false）。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class CppStaticAnalysisEngine implements StaticAnalysisEngine {

    private final CppAnalysisWorkerClient workerClient;
    private final CppWorkerProperties workerProperties;
    private final CppFindingPersistenceService findingPersistenceService;
    private final CppCallGraphPersistenceService callGraphPersistenceService;
    private final CppGraphCandidateService graphCandidateService;
    private final AnalysisRunService analysisRunService;

    private final Map<String, AnalysisResult> completedResults = new ConcurrentHashMap<String, AnalysisResult>();

    /** 已记账失败 run：failClosed 抛出的 IOException 会被外层 catch 二次捕获，
     * 防止 analysisRunService.fail 对同一 run 重复记账（C#/Python 同构引擎的存量隐患）。 */
    private final java.util.Set<String> failedRuns = ConcurrentHashMap.newKeySet();

    @Override
    public String engineCode() {
        return AnalysisEngineCodes.CPP_SAST;
    }

    @Override
    public Set<String> engineCodes() {
        return new HashSet<String>(Arrays.asList(
                AnalysisEngineCodes.CPP_SAST,
                "cpp-sast",
                "c-sast",
                "cxx-sast",
                "c/c++内置引擎",
                "C/C++ 内置引擎"
        ));
    }

    @Override
    public AnalysisCapabilities capabilities() {
        boolean worker = workerClient.localAvailable() || workerClient.remoteAvailable();
        log.info("[CPP_SAST] cli.scriptPathExists={} cli.localAvailable={} httpEnabled={}",
                StringUtils.hasText(workerProperties.getScriptPath()),
                workerClient.localAvailable(),
                workerProperties.isHttpEnabled());
        return AnalysisCapabilities.builder()
                .languages(new HashSet<String>(Arrays.asList(LanguageCodes.CPP)))
                .analysisLevel("AST_HEURISTIC")
                .sourceAnalysis(true)
                .bytecodeAnalysis(false)
                .mixedArtifactAnalysis(false)
                .callGraph(worker)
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
                request.setMaxCallDepth(Integer.valueOf(CppGraphCandidateService.DEEP_CALL_DEPTH));
            }
            Map<String, Object> envelope;
            // 进度细化：worker 阻塞分析期间 ticker 桥接渐近估算进度（46→78 段此前零上报）
            try (com.codeaudit.code_audit_backend.scan.WorkerPhaseProgressBridge bridge =
                         com.codeaudit.code_audit_backend.scan.WorkerPhaseProgressBridge.startWithTicker(
                                 ctx != null ? ctx.getProgressReporter() : null, "CPP")) {
                if (workerClient.remoteAvailable()) {
                    try {
                        envelope = workerClient.analyzeRemote(request, artifact);
                    } catch (Exception remoteError) {
                        log.warn("[CPP_SAST] HTTP failed, try CLI analysisRunId={} reason={}",
                                request.getAnalysisRunId(), remoteError.getMessage());
                        if (!workerClient.localAvailable()) {
                            return failClosed(request, remoteError);
                        }
                        envelope = workerClient.analyze(artifact, request);
                    }
                } else if (workerClient.localAvailable()) {
                    envelope = workerClient.analyze(artifact, request);
                } else {
                    return failClosed(request, new IllegalStateException(
                            "CPP Worker 未启用（analysis.cpp.worker.enabled / http-enabled 均未配置）"));
                }
            }
            Map<String, Object> facts = CppFactMapper.extractFacts(envelope);
            AnalysisResult result = CppFactMapper.toResult(request.getAnalysisRunId(), facts);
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
            log.info("[CPP_SAST] 分析完成 analysisRunId={} framework={} findings={}",
                    request.getAnalysisRunId(), framework, result.getFindings() == null ? 0 : result.getFindings().size());
            return new AnalysisHandle(request.getAnalysisRunId(), engineCode(), AnalysisState.COMPLETED,
                    engineCode(), engineCode(), null);
        } catch (Exception e) {
            return failClosed(request, e);
        }
    }

    /** fail-closed：M0 无 compat 正则实现，任何 worker 失败直接 FAILED（禁止静默改写 INTERNAL）。 */
    private AnalysisHandle failClosed(AnalysisRequest request, Exception error) throws IOException {
        if (workerProperties.isFallbackToCompat()) {
            log.warn("[CPP_SAST] fallbackToCompat=true 但 M0 无 compat 正则实现，仍按 fail-closed 处理");
        }
        IOException toThrow = error instanceof IOException ? (IOException) error
                : new IOException(error.getMessage(), error);
        if (request != null && request.getAnalysisRunId() != null
                && !failedRuns.add(request.getAnalysisRunId())) {
            throw toThrow; // 二次进入（外层 catch 重捕获）：已记账，直接上抛
        }
        analysisRunService.fail(request, engineCode(),
                error instanceof Exception ? (Exception) error : new RuntimeException(error));
        throw toThrow;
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
            throw new IllegalArgumentException("CPP_SAST 分析请求为空");
        }
        if (StringUtils.hasText(request.getLanguage()) && !LanguageCodes.isCpp(request.getLanguage())) {
            throw new IllegalArgumentException("CPP_SAST 仅支持 C/C++ 项目，当前语言: "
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
            throw new IllegalArgumentException("CPP_SAST 分析请求缺少制品路径");
        }
        Path artifactPath = Paths.get(path).normalize();
        if (!Files.exists(artifactPath)) {
            throw new IllegalArgumentException("CPP_SAST 制品路径不存在: " + artifactPath);
        }
        return artifactPath;
    }
}
