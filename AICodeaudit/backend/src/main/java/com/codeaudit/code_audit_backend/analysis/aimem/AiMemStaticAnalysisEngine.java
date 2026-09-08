package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.analysis.AnalysisCapabilities;
import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisHandle;
import com.codeaudit.code_audit_backend.analysis.AnalysisMetrics;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.AnalysisRunService;
import com.codeaudit.code_audit_backend.analysis.AnalysisState;
import com.codeaudit.code_audit_backend.analysis.AnalysisStatus;
import com.codeaudit.code_audit_backend.analysis.StaticAnalysisEngine;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
@RequiredArgsConstructor
@Slf4j
public class AiMemStaticAnalysisEngine implements StaticAnalysisEngine {

    private final AnalysisRunService analysisRunService;
    private final AiMemEngineProperties properties;
    private final AiMemCliAuditor cliAuditor;
    private final AiMemLlmAuditor llmAuditor;
    private final AiMemFindingPersistenceService findingPersistenceService;
    private final Map<String, AnalysisResult> completedResults = new ConcurrentHashMap<String, AnalysisResult>();

    @Override
    public String engineCode() {
        return AnalysisEngineCodes.AI_MEM;
    }

    @Override
    public java.util.Set<String> engineCodes() {
        return new HashSet<String>(Arrays.asList(
                AnalysisEngineCodes.AI_MEM,
                "ai-mem",
                "AI技能引擎",
                "AI 技能引擎",
                "AI审计引擎",
                "AI 审计引擎"
        ));
    }

    @Override
    public AnalysisCapabilities capabilities() {
        return AnalysisCapabilities.builder()
                .languages(new HashSet<String>(Arrays.asList("java", "go", "php", "csharp", "python", "javascript")))
                .sourceAnalysis(true)
                .bytecodeAnalysis(false)
                .mixedArtifactAnalysis(false)
                .callGraph(false)
                .pointsTo(false)
                .contextSensitive(false)
                .fieldSensitive(false)
                .flowSensitive(false)
                .incremental(false)
                .frameworkModels(true)
                .evidencePath(true)
                .cancellation(false)
                .legacyNeo4jTaint(false)
                .externalProcess(properties.isCliEnabled())
                .requiresSastPermit(false)
                .build();
    }

    @Override
    public AnalysisHandle submit(AnalysisRequest request) throws IOException {
        validateRequest(request);
        long start = System.currentTimeMillis();
        analysisRunService.start(request, engineCode());
        ScanProgressReporter reporter = request.getScanExecutionContext() != null
                ? request.getScanExecutionContext().getProgressReporter() : null;
        try {
            if (reporter != null) {
                reporter.update(12, ScanStage.AI_AUDIT, "Pi Agent 加载 skill 目录并审计源码...");
            }
            Path artifactPath = resolveArtifactPath(request);
            List<UnifiedFinding> findings;
            String effectiveEngine = engineCode();
            String degraded = null;
            if (cliAuditor.enabled()) {
                Path playbook = materializePlaybook();
                findings = cliAuditor.run(request, artifactPath, playbook);
                effectiveEngine = engineCode() + "+CLI";
            } else {
                findings = llmAuditor.run(request, artifactPath);
            }
            if (findings == null) {
                findings = Collections.emptyList();
            }
            AnalysisResult result = AnalysisResult.builder()
                    .analysisRunId(request.getAnalysisRunId())
                    .state(AnalysisState.COMPLETED)
                    .completeness(AnalysisCompleteness.COMPLETE)
                    .engine(engineCode())
                    .requestedEngine(engineCode())
                    .effectiveEngine(effectiveEngine)
                    .analyzerVersion("ai-mem-playbook/1")
                    .modelPackVersion("security-audit")
                    .profile(request.getProfile())
                    .findings(findings)
                    .legacyRuleResults(Collections.<Long, List<Map<String, Object>>>emptyMap())
                    .degradedReason(degraded)
                    .metrics(AnalysisMetrics.builder()
                            .elapsedMs(System.currentTimeMillis() - start)
                            .candidateFindingCount(findings.size())
                            .build())
                    .build();
            int persisted = findingPersistenceService.persist(request, result);
            result.getMetrics().setPersistedFindingCount(persisted);
            completedResults.put(request.getAnalysisRunId(), result);
            analysisRunService.complete(result);
            if (reporter != null) {
                reporter.update(88, ScanStage.AI_AUDIT,
                        "AI 技能引擎完成，候选 " + findings.size() + " 条");
            }
            return AnalysisHandle.of(request.getAnalysisRunId(), engineCode(), AnalysisState.COMPLETED);
        } catch (Exception e) {
            analysisRunService.fail(request, engineCode(), e);
            if (e instanceof IOException) {
                throw (IOException) e;
            }
            if (e instanceof RuntimeException) {
                throw (RuntimeException) e;
            }
            throw new IOException("AI 技能引擎失败: " + e.getMessage(), e);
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
        if (request == null || !StringUtils.hasText(request.getAnalysisRunId())) {
            throw new IllegalArgumentException("AI 技能引擎请求缺少 analysisRunId");
        }
    }

    private Path resolveArtifactPath(AnalysisRequest request) {
        ScanExecutionContext ctx = request.getScanExecutionContext();
        String raw = request.getArtifactPath();
        if (!StringUtils.hasText(raw) && ctx != null) {
            raw = ctx.getArtifactPath();
        }
        if (!StringUtils.hasText(raw)) {
            throw new IllegalArgumentException("AI 技能引擎缺少制品路径");
        }
        Path path = Paths.get(raw);
        if (!path.isAbsolute() && ctx != null && StringUtils.hasText(ctx.getArtifactPath())) {
            path = Paths.get(ctx.getArtifactPath());
        }
        return path.toAbsolutePath().normalize();
    }

    private Path materializePlaybook() throws IOException {
        Path temp = Files.createTempFile("ai-mem-playbook-", ".md");
        ClassPathResource resource = new ClassPathResource("ai-audit-engine/playbook.md");
        if (resource.exists()) {
            Files.copy(resource.getInputStream(), temp, StandardCopyOption.REPLACE_EXISTING);
        }
        temp.toFile().deleteOnExit();
        return temp;
    }
}
