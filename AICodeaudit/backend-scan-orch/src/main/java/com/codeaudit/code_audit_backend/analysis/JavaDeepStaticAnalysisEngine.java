package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.rule.JavaDeepRulePack;
import com.codeaudit.code_audit_backend.analysis.rule.JavaDeepRulePackService;
import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerProperties;
import com.codeaudit.code_audit_backend.audit.SastRuleExecutionResult;
import com.codeaudit.code_audit_backend.audit.SastRuleNeo4jEngine;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;


/**
 * Java high-precision analysis engine slot.
 * <p>
 * Phase 0 keeps this engine selectable and separately observable while reusing
 * the current SAST persistence path. Phase 1 replaces the submit body with the
 * Java 17/21 worker client without changing project configuration or task
 * dispatch contracts.
 * </p>
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class JavaDeepStaticAnalysisEngine implements StaticAnalysisEngine {

    private final SastRuleNeo4jEngine sastRuleNeo4jEngine;
    private final AnalysisRunService analysisRunService;
    private final JavaDeepWorkerClient workerClient;
    private final JavaDeepWorkerProperties workerProperties;
    private final JavaDeepRulePackService rulePackService;
    private final JavaDeepFindingPersistenceService findingPersistenceService;
    private final AnalysisResultRetentionCache completedResults = new AnalysisResultRetentionCache();

    @Override
    public String engineCode() {
        return AnalysisEngineCodes.JAVA_DEEP;
    }

    @Override
    public java.util.Set<String> engineCodes() {
        return new HashSet<String>(Arrays.asList(
                AnalysisEngineCodes.JAVA_DEEP,
                "java-deep",
                "Java高精度引擎",
                "Java 高精度引擎",
                "Java 深度引擎",
                "高精度引擎"
        ));
    }

    @Override
    public AnalysisCapabilities capabilities() {
        return AnalysisCapabilities.builder()
                .languages(new HashSet<String>(Arrays.asList("java")))
                .sourceAnalysis(true)
                .bytecodeAnalysis(false)
                .mixedArtifactAnalysis(false)
                .callGraph(true)
                .pointsTo(false)
                .contextSensitive(false)
                .fieldSensitive(true)
                .flowSensitive(true)
                .incremental(false)
                .frameworkModels(false)
                .evidencePath(true)
                .cancellation(workerClient.remoteAvailable())
                .legacyNeo4jTaint(!workerClient.remoteAvailable() || workerProperties.isFallbackToCompat())
                .externalProcess(workerClient.remoteAvailable())
                .requiresSastPermit(!workerClient.remoteAvailable() || workerProperties.isFallbackToCompat())
                .build();
    }

    @Override
    public AnalysisHandle submit(AnalysisRequest request) throws IOException {
        validateRequest(request);
        attachRulePack(request);
        if (workerClient.remoteAvailable()) {
            return submitRemote(request);
        }
        if (!workerProperties.isFallbackToCompat()) {
            throw new IllegalStateException("JAVA_DEEP Worker 未启用或不可用，且已关闭兼容回退");
        }
        return submitCompat(request, "JAVA_DEEP Worker 未启用或不可用");
    }

    private AnalysisHandle submitRemote(AnalysisRequest request) throws IOException {
        analysisRunService.start(request, engineCode());
        try {
            AnalysisHandle remoteHandle = workerClient.submit(request);
            if (!request.getAnalysisRunId().equals(remoteHandle.getAnalysisRunId())) {
                throw new IllegalStateException("JAVA_DEEP Worker 返回的 analysisRunId 与请求不一致: "
                        + remoteHandle.getAnalysisRunId());
            }
            // 进度细化：轮询等待期间按 worker state 桥接渐近估算进度（46→78 段此前零上报）
            com.codeaudit.code_audit_backend.scan.ScanProgressReporter deepReporter =
                    request.getScanExecutionContext() != null
                            ? request.getScanExecutionContext().getProgressReporter() : null;
            try (com.codeaudit.code_audit_backend.scan.WorkerPhaseProgressBridge bridge =
                         com.codeaudit.code_audit_backend.scan.WorkerPhaseProgressBridge.start(deepReporter, "JAVA_DEEP")) {
                AnalysisResult result = normalizeRemoteResult(workerClient.collectBlocking(
                        remoteHandle.getAnalysisRunId(), request, bridge::tick), request);
                completedResults.put(request.getAnalysisRunId(), result);
                findingPersistenceService.persist(request, result);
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
            if (workerProperties.isFallbackToCompat()) {
                log.warn("JAVA_DEEP Worker 执行失败，已回落到兼容模式 analysisRunId={} reason={}",
                        request.getAnalysisRunId(), remoteError.getMessage());
                return submitCompat(request, remoteError.getMessage());
            }
            if (remoteError instanceof IOException) {
                throw (IOException) remoteError;
            }
            if (remoteError instanceof RuntimeException) {
                throw (RuntimeException) remoteError;
            }
            throw new IOException("JAVA_DEEP Worker 分析失败: " + remoteError.getMessage(), remoteError);
        }
    }

    private AnalysisHandle submitCompat(AnalysisRequest request, String fallbackReason) throws IOException {
        long start = System.currentTimeMillis();
        analysisRunService.start(request, AnalysisEngineCodes.INTERNAL);
        try {
            SastRuleExecutionResult execution = sastRuleNeo4jEngine.executeForTaskDetailed(
                    request.getScanExecutionContext(), request.getIncrementalScanPlan());
            AnalysisResult result = AnalysisResult.completed(
                    request.getAnalysisRunId(),
                    AnalysisEngineCodes.INTERNAL,
                    request.getProfile(),
                    execution.getRuleResults(),
                    System.currentTimeMillis() - start);
            result.setFindings(execution.getFindings());
            // 兼容回退走的是 CPG 通道：保留行索引同样要带给附加检测器阶段（TODO-249）
            result.setSinkRetainedIndex(execution.getSinkRetainedIndex());
            result.getMetrics().setStageMetrics(execution.getStageMetrics());
            result.setAnalyzerVersion("sast-neo4j-compat");
            result.setModelPackVersion(request.getModelPackVersion());
            // 降级即覆盖不完整：内置兼容引擎 ≠ JAVA_DEEP 原生 Worker。不设置时下游会把
            // null completeness 补成 COMPLETE，降级被伪装成完整覆盖（自动关闭闸门被打开）。
            result.setCompleteness(AnalysisCompleteness.PARTIAL);
            result.setWarnings(Collections.singletonList(AnalysisWarning.builder()
                    .code("JAVA_DEEP_COMPAT_FALLBACK")
                    .message("JAVA_DEEP 未实际执行，已使用内置兼容引擎: "
                            + (fallbackReason != null ? fallbackReason : "unknown"))
                    .stage("ENGINE_FALLBACK")
                    .build()));
            result.setRequestedEngine(request.getEngine());
            result.setEffectiveEngine(AnalysisEngineCodes.INTERNAL);
            result.setDegradedReason(fallbackReason);
            result.setEngine(AnalysisEngineCodes.INTERNAL);
            completedResults.put(request.getAnalysisRunId(), result);
            analysisRunService.complete(result);
            return AnalysisHandle.of(
                    request.getAnalysisRunId(),
                    AnalysisEngineCodes.INTERNAL,
                    AnalysisState.COMPLETED,
                    request.getEngine(),
                    AnalysisEngineCodes.INTERNAL,
                    fallbackReason);
        } catch (Exception e) {
            analysisRunService.fail(request, AnalysisEngineCodes.INTERNAL, e);
            if (e instanceof IOException) {
                throw (IOException) e;
            }
            if (e instanceof RuntimeException) {
                throw (RuntimeException) e;
            }
            throw new IOException("JAVA_DEEP 分析失败: " + e.getMessage(), e);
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
                log.debug("查询 JAVA_DEEP Worker 状态失败 analysisRunId={} reason={}", analysisRunId, e.getMessage());
            }
        }
        return AnalysisStatus.builder()
                .analysisRunId(analysisRunId)
                .engine(result != null ? defaultText(result.getEffectiveEngine(), result.getEngine()) : engineCode())
                .requestedEngine(result != null ? defaultText(result.getRequestedEngine(), engineCode()) : engineCode())
                .effectiveEngine(result != null ? defaultText(result.getEffectiveEngine(), result.getEngine()) : engineCode())
                .degradedReason(result != null ? result.getDegradedReason() : null)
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
        try {
            workerClient.cancel(analysisRunId);
        } catch (Exception e) {
            log.debug("取消 JAVA_DEEP Worker 任务失败 analysisRunId={} reason={}", analysisRunId, e.getMessage());
        }
    }

    private void validateRequest(AnalysisRequest request) {
        if (request == null || request.getScanExecutionContext() == null) {
            throw new IllegalArgumentException("JAVA_DEEP 分析请求缺少扫描上下文");
        }
    }

    private void attachRulePack(AnalysisRequest request) {
        JavaDeepRulePack rulePack = rulePackService.buildEnabledRulePack();
        Map<String, Object> options = request.getAnalyzerOptions() != null
                ? new HashMap<String, Object>(request.getAnalyzerOptions())
                : new HashMap<String, Object>();
        options.put(JavaDeepRulePackService.OPTION_RULE_PACK, rulePack);
        request.setAnalyzerOptions(options);
        request.setModelPackVersion(rulePack.getVersion());
        request.setRuleCodes(extractRuleCodes(rulePack));
    }

    private List<String> extractRuleCodes(JavaDeepRulePack rulePack) {
        if (rulePack == null || rulePack.getRules() == null || rulePack.getRules().isEmpty()) {
            return Collections.<String>emptyList();
        }
        List<String> ruleCodes = new ArrayList<String>();
        for (com.codeaudit.code_audit_backend.analysis.rule.JavaDeepRuleSpec rule : rulePack.getRules()) {
            if (rule != null && rule.getRuleCode() != null) {
                ruleCodes.add(rule.getRuleCode());
            }
        }
        return ruleCodes;
    }

    private AnalysisResult normalizeRemoteResult(AnalysisResult result, AnalysisRequest request) {
        if (result == null) {
            throw new IllegalStateException("JAVA_DEEP Worker 未返回分析结果");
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
            result.setEffectiveEngine(defaultText(result.getEngine(), request.getEngine()));
        }
        result.setEngine(defaultText(result.getEffectiveEngine(), result.getEngine()));
        if (!StringUtils.hasText(result.getDegradedReason())) {
            result.setDegradedReason(deriveDegradedReason(result.getWarnings()));
        }
        if (result.getProfile() == null) {
            result.setProfile(request.getProfile());
        }
        if (result.getLegacyRuleResults() == null) {
            result.setLegacyRuleResults(Collections.<Long, java.util.List<java.util.Map<String, Object>>>emptyMap());
        }
        return result;
    }

    private Exception asException(Throwable throwable) {
        if (throwable instanceof Exception) {
            return (Exception) throwable;
        }
        return new RuntimeException(throwable);
    }

    private String deriveDegradedReason(List<AnalysisWarning> warnings) {
        if (warnings == null || warnings.isEmpty()) {
            return null;
        }
        for (AnalysisWarning warning : warnings) {
            if (warning == null || !isDegradedWarningCode(warning.getCode())) {
                continue;
            }
            return StringUtils.hasText(warning.getMessage()) ? warning.getMessage() : warning.getCode();
        }
        return null;
    }

    private boolean isDegradedWarningCode(String code) {
        return "ANALYSIS_ARTIFACT_MISSING".equals(code)
                || "ANALYSIS_ARTIFACT_CORRUPTED".equals(code)
                || "ANALYSIS_ARTIFACT_TRUNCATED".equals(code)
                || "ANALYSIS_CLASS_TRUNCATED".equals(code)
                || "ANALYSIS_CLASSPATH_INCOMPLETE".equals(code)
                || "ARCHIVE_ENTRY_LIMIT_REACHED".equals(code)
                || "NESTED_ARCHIVE_LIMIT_REACHED".equals(code)
                || "NESTED_ARCHIVE_TRUNCATED".equals(code)
                || "CLASS_FILE_LIMIT_REACHED".equals(code)
                || "JVM_METHOD_LIMIT_REACHED".equals(code)
                || "CLASSPATH_MODE_DEGRADED".equals(code);
    }

    private String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
