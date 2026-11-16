package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.rule.GoDeepRulePack;
import com.codeaudit.code_audit_backend.analysis.rule.GoDeepRulePackService;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerProperties;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.scan.ArtifactDetectorScanResult;
import com.codeaudit.code_audit_backend.scan.ArtifactSimpleDetectorScanService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

@Component
@RequiredArgsConstructor
@Slf4j
public class GoDeepStaticAnalysisEngine implements StaticAnalysisEngine {

    private final AnalysisRunService analysisRunService;
    private final GoDeepWorkerClient workerClient;
    private final GoDeepWorkerProperties workerProperties;
    private final GoDeepRulePackService rulePackService;
    private final GoDeepCallGraphPersistenceService callGraphPersistenceService;
    private final GoDeepFindingPersistenceService findingPersistenceService;
    private final ArtifactSimpleDetectorScanService artifactSimpleDetectorScanService;
    private final Map<String, AnalysisResult> completedResults =
            new ConcurrentHashMap<String, AnalysisResult>();

    @Override
    public String engineCode() {
        return AnalysisEngineCodes.GO_DEEP;
    }

    @Override
    public java.util.Set<String> engineCodes() {
        return new HashSet<String>(Arrays.asList(
                AnalysisEngineCodes.GO_DEEP,
                "go-deep",
                "go_deep",
                "Go高精度引擎",
                "Go 高精度引擎",
                "Go AST 引擎",
                "Go AST引擎"
        ));
    }

    @Override
    public AnalysisCapabilities capabilities() {
        return AnalysisCapabilities.builder()
                .languages(new HashSet<String>(Collections.singletonList("go")))
                // GO-003：Worker 当前为 AST + 静态类型提示的启发式分析（无 go/types/SSA/指针分析）
                .analysisLevel("AST_HEURISTIC")
                .sourceAnalysis(true)
                .bytecodeAnalysis(false)
                .mixedArtifactAnalysis(false)
                .callGraph(workerClient.remoteAvailable())
                .pointsTo(false)
                .contextSensitive(false)
                .fieldSensitive(false)
                .flowSensitive(workerClient.remoteAvailable())
                .incremental(false)
                .frameworkModels(false)
                .evidencePath(true)
                .cancellation(workerClient.remoteAvailable())
                .legacyNeo4jTaint(false)
                .externalProcess(workerClient.remoteAvailable())
                .requiresSastPermit(workerClient.remoteAvailable())
                .build();
    }

    @Override
    public AnalysisHandle submit(AnalysisRequest request) throws IOException {
        validateRequest(request);
        attachRulePack(request);
        if (workerClient.remoteAvailable()) {
            return submitRemote(request);
        }
        if (!workerProperties.isFallbackToDetector()) {
            throw new IllegalStateException("GO_DEEP Worker 未启用，且已关闭 Go detector fallback");
        }
        return submitCompat(request, "GO_DEEP Worker 未启用或不可用");
    }

    private AnalysisHandle submitRemote(AnalysisRequest request) throws IOException {
        analysisRunService.start(request, engineCode());
        try {
            AnalysisHandle remoteHandle = workerClient.submit(request);
            if (!request.getAnalysisRunId().equals(remoteHandle.getAnalysisRunId())) {
                throw new IllegalStateException("GO_DEEP Worker 返回的 analysisRunId 与请求不一致: "
                        + remoteHandle.getAnalysisRunId());
            }
            // 进度细化：轮询等待期间按 worker state 桥接渐近估算进度（46→78 段此前零上报）
            com.codeaudit.code_audit_backend.scan.ScanProgressReporter deepReporter =
                    request.getScanExecutionContext() != null
                            ? request.getScanExecutionContext().getProgressReporter() : null;
            try (com.codeaudit.code_audit_backend.scan.WorkerPhaseProgressBridge bridge =
                         com.codeaudit.code_audit_backend.scan.WorkerPhaseProgressBridge.start(deepReporter, "GO_DEEP")) {
                AnalysisResult result = normalizeRemoteResult(
                        workerClient.collectBlocking(remoteHandle.getAnalysisRunId(), request, bridge::tick), request);
                callGraphPersistenceService.persist(
                        request.getProjectId(), request.getAnalysisRunId(), result.getCallGraph());
                int persistedCount = findingPersistenceService.persist(request, result);
                result.getMetrics().setPersistedFindingCount(persistedCount);
                // PR-6 观测面：运行级链证据摘要（有链率/物化链数/信封体积）
                findingPersistenceService.logChainEvidenceRunSummary(request.getAnalysisRunId());
                completedResults.put(request.getAnalysisRunId(), result);
                analysisRunService.complete(result);
                return AnalysisHandle.of(
                        request.getAnalysisRunId(),
                        defaultText(result.getEffectiveEngine(), engineCode()),
                        AnalysisState.COMPLETED,
                        defaultText(result.getRequestedEngine(), request.getEngine()),
                        defaultText(result.getEffectiveEngine(), result.getEngine()),
                        result.getDegradedReason());
            }
        } catch (Exception remoteError) {
            analysisRunService.fail(request, engineCode(), asException(remoteError));
            if (workerProperties.isFallbackToDetector()) {
                log.warn("GO_DEEP Worker 执行失败，回落到 Go detector analysisRunId={} reason={}",
                        request.getAnalysisRunId(), remoteError.getMessage());
                return submitCompat(request, remoteError.getMessage());
            }
            if (remoteError instanceof IOException) {
                throw (IOException) remoteError;
            }
            if (remoteError instanceof RuntimeException) {
                throw (RuntimeException) remoteError;
            }
            throw new IOException("GO_DEEP Worker 分析失败: " + remoteError.getMessage(), remoteError);
        }
    }

    private AnalysisHandle submitCompat(AnalysisRequest request, String fallbackReason) throws IOException {
        long start = System.currentTimeMillis();
        analysisRunService.start(request, AnalysisEngineCodes.INTERNAL);
        try {
            List<VulnerabilityDTO> detectorFindings = new ArrayList<VulnerabilityDTO>();
            ArtifactDetectorScanResult scanResult =
                    artifactSimpleDetectorScanService.scanAndCollectDetailed(
                            request.getScanExecutionContext(),
                            Paths.get(request.getArtifactPath()),
                            request.getIncrementalScanPlan(),
                            detectorFindings);
            AnalysisResult result = AnalysisResult.completed(
                    request.getAnalysisRunId(),
                    AnalysisEngineCodes.INTERNAL,
                    request.getProfile(),
                    Collections.<Long, List<Map<String, Object>>>emptyMap(),
                    System.currentTimeMillis() - start);
            result.setFindings(toUnifiedFindings(request, detectorFindings));
            result.setAnalyzerVersion("go-detector-compat/1");
            result.setModelPackVersion(request.getModelPackVersion());
            // 降级即覆盖不完整：detector 文本级 ≠ Go 原生深度分析，COMPLETE 会让下游把
            // fallback 结果当完整覆盖（自动关闭闸门被打开 = 误关闭）。配 COMPAT_FALLBACK
            // warning 与 PATTERN 能力分级，降级必须三处可观测。
            result.setCompleteness(AnalysisCompleteness.PARTIAL);
            result.setWarnings(new ArrayList<AnalysisWarning>(
                    scanResult != null && scanResult.getWarnings() != null
                            ? scanResult.getWarnings() : Collections.<AnalysisWarning>emptyList()));
            result.getWarnings().add(AnalysisWarning.builder()
                    .code("GO_DEEP_COMPAT_FALLBACK")
                    .message("GO_DEEP 未实际执行 Go 原生 Worker，已使用内置 Go detector: "
                            + defaultText(fallbackReason, "unknown"))
                    .stage("ENGINE_FALLBACK")
                    .severity("WARNING")
                    .build());
            result.setRequestedEngine(request.getEngine());
            result.setEffectiveEngine(AnalysisEngineCodes.INTERNAL);
            result.setDegradedReason(fallbackReason);
            result.setEngine(AnalysisEngineCodes.INTERNAL);
            // GO-018：降级结果不得宣称 GO_DEEP 的调用链/污点覆盖——能力分级
            // 显式标注为 PATTERN（detector 文本级），供列表与报告区分解读。
            result.setAnalysisLevel("PATTERN");
            result.getMetrics().setCandidateFindingCount(detectorFindings.size());
            result.getMetrics().setPersistedFindingCount(0);
            int persistedCount = findingPersistenceService.persist(request, result);
            result.getMetrics().setPersistedFindingCount(persistedCount);
            // PR-6 观测面：运行级链证据摘要（有链率/物化链数/信封体积）
            findingPersistenceService.logChainEvidenceRunSummary(request.getAnalysisRunId());
            ensureLegacyProjection(result);
            completedResults.put(request.getAnalysisRunId(), result);
            analysisRunService.complete(result);
            return AnalysisHandle.of(request.getAnalysisRunId(), AnalysisEngineCodes.INTERNAL,
                    AnalysisState.COMPLETED, request.getEngine(),
                    AnalysisEngineCodes.INTERNAL, fallbackReason);
        } catch (Exception error) {
            analysisRunService.fail(request, AnalysisEngineCodes.INTERNAL, asException(error));
            if (error instanceof IOException) {
                throw (IOException) error;
            }
            if (error instanceof RuntimeException) {
                throw (RuntimeException) error;
            }
            throw new IOException("GO_DEEP detector fallback 分析失败: " + error.getMessage(), error);
        }
    }

    @Override
    public AnalysisStatus query(String analysisRunId) {
        AnalysisResult result = completedResults.get(analysisRunId);
        if (result == null && workerClient.remoteAvailable()) {
            try {
                AnalysisStatus remoteStatus = workerClient.query(analysisRunId);
                if (remoteStatus != null) {
                    return remoteStatus;
                }
            } catch (Exception e) {
                log.debug("查询 GO_DEEP Worker 状态失败 analysisRunId={} reason={}",
                        analysisRunId, e.getMessage());
            }
        }
        return AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(result != null ? defaultText(result.getEffectiveEngine(), result.getEngine()) : engineCode())
                .requestedEngine(result != null ? defaultText(result.getRequestedEngine(), engineCode()) : engineCode())
                .effectiveEngine(result != null ? defaultText(result.getEffectiveEngine(), result.getEngine()) : engineCode())
                .degradedReason(result != null ? result.getDegradedReason() : null)
                .completeness(result != null ? result.getCompleteness() : null)
                .state(result != null ? result.getState() : AnalysisState.QUEUED)
                .progressPercent(result != null ? 100 : 0)
                .stage(result != null ? "COMPLETED" : "QUEUED")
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
        try {
            workerClient.cancel(analysisRunId);
        } catch (Exception e) {
            log.debug("取消 GO_DEEP Worker 任务失败 analysisRunId={} reason={}",
                    analysisRunId, e.getMessage());
        }
    }

    private void attachRulePack(AnalysisRequest request) {
        GoDeepRulePack rulePack = rulePackService.buildEnabledRulePack();
        Map<String, Object> options = request.getAnalyzerOptions() != null
                ? new HashMap<String, Object>(request.getAnalyzerOptions())
                : new HashMap<String, Object>();
        options.put(GoDeepRulePackService.OPTION_RULE_PACK, rulePack);
        Map<String, Object> goOptions = options.get("options") instanceof Map
                ? new HashMap<String, Object>((Map<String, Object>) options.get("options"))
                : new HashMap<String, Object>();
        goOptions.put("includeTests", workerProperties.isIncludeTests());
        goOptions.put("includeGenerated", workerProperties.isIncludeGenerated());
        goOptions.put("maxCallDepth", workerProperties.getMaxCallDepth());
        goOptions.put("maxPathsPerFinding", workerProperties.getMaxPathsPerFinding());
        options.put("options", goOptions);
        request.setAnalyzerOptions(options);
        request.setModelPackVersion(rulePack.getVersion());
        List<String> codes = new ArrayList<String>();
        if (rulePack.getRules() != null) {
            for (com.codeaudit.code_audit_backend.analysis.rule.GoDeepRuleSpec rule
                    : rulePack.getRules()) {
                if (rule != null && StringUtils.hasText(rule.getRuleCode())) {
                    codes.add(rule.getRuleCode());
                }
            }
        }
        request.setRuleCodes(codes);
    }

    private AnalysisResult normalizeRemoteResult(AnalysisResult result, AnalysisRequest request) {
        if (result == null) {
            throw new IllegalStateException("GO_DEEP Worker 未返回分析结果");
        }
        result.setAnalysisRunId(request.getAnalysisRunId());
        if (result.getState() == null) {
            result.setState(AnalysisState.COMPLETED);
        }
        if (result.getEngine() == null) {
            result.setEngine(engineCode());
        }
        if (!StringUtils.hasText(result.getRequestedEngine())) {
            result.setRequestedEngine(request.getEngine());
        }
        if (!StringUtils.hasText(result.getEffectiveEngine())) {
            result.setEffectiveEngine(result.getEngine());
        }
        result.setEngine(defaultText(result.getEffectiveEngine(), result.getEngine()));
        if (result.getProfile() == null) {
            result.setProfile(request.getProfile());
        }
        if (result.getFindings() == null) {
            result.setFindings(new ArrayList<UnifiedFinding>());
        }
        ensureLegacyProjection(result);
        if (result.getCompleteness() == null) {
            result.setCompleteness(AnalysisCompleteness.COMPLETE);
        }
        if (result.getMetrics() == null) {
            result.setMetrics(AnalysisMetrics.builder().build());
        }
        return result;
    }

    /**
     * The Go worker uses the canonical UnifiedFinding contract. Older scan
     * snapshots still consume grouped map rows, so project findings at the
     * engine boundary without changing the evidence/persistence contract.
     */
    static void ensureLegacyProjection(AnalysisResult result) {
        if (result == null) {
            return;
        }
        Map<Long, List<Map<String, Object>>> legacy = result.getLegacyRuleResults();
        if (legacy == null || legacy.isEmpty()) {
            legacy = toLegacyRuleResults(result.getFindings());
            result.setLegacyRuleResults(legacy);
        }
        if (result.getMetrics() == null) {
            result.setMetrics(AnalysisMetrics.builder().build());
        }
        result.getMetrics().setRuleGroupCount(legacy.size());
        result.getMetrics().setCandidateFindingCount(countLegacyFindings(legacy));
    }

    private static Map<Long, List<Map<String, Object>>> toLegacyRuleResults(
            List<UnifiedFinding> findings) {
        Map<String, List<UnifiedFinding>> grouped = new TreeMap<String, List<UnifiedFinding>>();
        if (findings != null) {
            for (UnifiedFinding finding : findings) {
                if (finding == null) {
                    continue;
                }
                String ruleCode = StringUtils.hasText(finding.getRuleCode())
                        ? finding.getRuleCode() : "go-deep:unknown";
                List<UnifiedFinding> group = grouped.get(ruleCode);
                if (group == null) {
                    group = new ArrayList<UnifiedFinding>();
                    grouped.put(ruleCode, group);
                }
                group.add(finding);
            }
        }
        Map<Long, List<Map<String, Object>>> result =
                new LinkedHashMap<Long, List<Map<String, Object>>>();
        long groupId = -1L;
        for (List<UnifiedFinding> group : grouped.values()) {
            List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
            for (UnifiedFinding finding : group) {
                rows.add(toLegacyRow(finding));
            }
            result.put(groupId--, rows);
        }
        return result;
    }

    private static Map<String, Object> toLegacyRow(UnifiedFinding finding) {
        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("findingKey", finding.getFindingKey());
        row.put("findingFingerprint", finding.getFindingKey());
        row.put("ruleCode", finding.getRuleCode());
        row.put("ruleVersion", finding.getRuleVersion());
        row.put("ruleName", finding.getTitle());
        row.put("message", finding.getDescription());
        row.put("recommendation", finding.getRecommendation());
        row.put("sinkPattern", finding.getRulePattern());
        row.put("type", finding.getType());
        row.put("severity", finding.getSeverity());
        row.put("file", finding.getFile());
        row.put("line", finding.getLine());
        row.put("methodName", finding.getMethodName());
        row.put("proofStatus", finding.getProofStatus() != null
                ? finding.getProofStatus().name() : null);
        row.put("hit", finding.getProofStatus() != null
                ? finding.getProofStatus().toLegacyHit() : null);
        row.put("confidenceScore", finding.getConfidenceScore());
        row.put("degradationReason", finding.getDegradationReason());
        row.put("evidence", finding.getEvidence());
        row.put("scoreBreakdown", finding.getScoreBreakdown());
        row.put("chains", finding.getChains());
        return row;
    }

    private static int countLegacyFindings(Map<Long, List<Map<String, Object>>> result) {
        if (result == null || result.isEmpty()) {
            return 0;
        }
        int total = 0;
        for (List<Map<String, Object>> group : result.values()) {
            if (group != null) {
                total += group.size();
            }
        }
        return total;
    }


    /** GO-018：降级通道置信度封顶（null 视为按封顶值）。 */
    private static Double capConfidence(Double value, double ceiling) {
        if (value == null) {
            return ceiling;
        }
        return Math.min(value, ceiling);
    }

    private List<UnifiedFinding> toUnifiedFindings(AnalysisRequest request,
                                                    List<VulnerabilityDTO> dtos) {
        List<UnifiedFinding> findings = new ArrayList<UnifiedFinding>();
        if (dtos == null) {
            return findings;
        }
        for (VulnerabilityDTO dto : dtos) {
            if (dto == null) {
                continue;
            }
            Integer line = null;
            try {
                line = StringUtils.hasText(dto.getLine()) ? Integer.valueOf(dto.getLine()) : null;
            } catch (NumberFormatException ignored) {
                // Keep an unknown source line as null.
            }
            FindingVerdict verdict = FindingVerdict.resolve(dto.getProofStatus(), dto.getHit());
            UnifiedFinding finding = UnifiedFinding.builder()
                    .findingKey(dto.getFindingFingerprint())
                    .projectId(request.getProjectId())
                    .auditTaskId(request.getTaskId())
                    .engine(AnalysisEngineCodes.INTERNAL)
                    .engineVersion("go-detector-compat/1")
                    .algorithmVersion("go-detector-compat/1")
                    .ruleCode(dto.getSlink())
                    .ruleVersion(request.getModelPackVersion())
                    .title(dto.getName())
                    .description(dto.getDescription())
                    .recommendation(dto.getRecommendation())
                    .rulePattern(dto.getSlink())
                    .type(dto.getType())
                    .severity(dto.getSeverity())
                    .file(dto.getFile())
                    .line(line)
                    .methodName(dto.getMethodName())
                    .proofStatus(verdict)
                    // GO-018：降级结果统一降低置信度（封顶 0.5）并声明缺失能力，
                    // 不得与 GO_DEEP 的调用链/污点结果混同解读。
                    .confidenceScore(capConfidence(dto.getConfidenceScore(), 0.5d))
                    .degradationReason("GO_DEEP_WORKER_FALLBACK:"
                            + "missing=call_graph,taint_propagation,sanitizer_semantics")
                    .build();
            if (!StringUtils.hasText(finding.getFindingKey())) {
                finding.setFindingKey(UnifiedFindingFingerprint.compute(finding));
            }
            findings.add(finding);
        }
        return findings;
    }

    private void validateRequest(AnalysisRequest request) {
        if (request == null || request.getScanExecutionContext() == null) {
            throw new IllegalArgumentException("GO_DEEP 分析请求缺少扫描上下文");
        }
        if (!StringUtils.hasText(request.getArtifactPath())) {
            throw new IllegalArgumentException("GO_DEEP 分析请求缺少 artifactPath");
        }
    }

    private Exception asException(Throwable throwable) {
        return throwable instanceof Exception
                ? (Exception) throwable : new RuntimeException(throwable);
    }

    private String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
