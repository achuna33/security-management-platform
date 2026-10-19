package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.rule.JavaDeepRulePackService;
import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerProperties;
import com.codeaudit.code_audit_backend.audit.SastRuleExecutionResult;
import com.codeaudit.code_audit_backend.audit.SastRuleNeo4jEngine;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 回归（2026-10 修复）：JAVA_DEEP Worker 不可用回落内置兼容引擎时，
 * 降级即覆盖不完整——compat 结果必须标 PARTIAL（原实现不设置 completeness，
 * 下游把 null 补成 COMPLETE，降级被伪装成完整覆盖，自动关闭闸门被打开）。
 */
@ExtendWith(MockitoExtension.class)
class JavaDeepStaticAnalysisEngineFallbackTest {

    @Mock
    private SastRuleNeo4jEngine sastRuleNeo4jEngine;
    @Mock
    private AnalysisRunService analysisRunService;
    @Mock
    private JavaDeepWorkerClient workerClient;
    @Mock
    private JavaDeepWorkerProperties workerProperties;
    @Mock
    private JavaDeepRulePackService rulePackService;
    @Mock
    private JavaDeepFindingPersistenceService findingPersistenceService;

    @Test
    void compatFallbackMarksPartialAndWarns() throws Exception {
        when(workerClient.remoteAvailable()).thenReturn(false);
        when(workerProperties.isFallbackToCompat()).thenReturn(true);
        lenient().when(rulePackService.buildEnabledRulePack()).thenReturn(
                com.codeaudit.code_audit_backend.analysis.rule.JavaDeepRulePack.builder()
                        .schemaVersion(JavaDeepRulePackService.SCHEMA_VERSION)
                        .source("test")
                        .version("java-rules-test")
                        .rules(Collections.emptyList())
                        .build());
        SastRuleExecutionResult execution = SastRuleExecutionResult.detailed(
                "java",
                Collections.<com.codeaudit.code_audit_backend.entity.SastRule>emptyList(),
                42,
                Collections.<Long, java.util.List<java.util.Map<String, Object>>>emptyMap(),
                0, 0, 0, 0, 0, 1,
                Collections.<com.codeaudit.code_audit_backend.analysis.AnalysisWarning>emptyList(),
                new java.util.LinkedHashMap<String, Object>());
        when(sastRuleNeo4jEngine.executeForTaskDetailed(any(ScanExecutionContext.class), any()))
                .thenReturn(execution);
        lenient().when(findingPersistenceService.persist(any(AnalysisRequest.class), any(AnalysisResult.class)))
                .thenReturn(0);

        JavaDeepStaticAnalysisEngine engine = new JavaDeepStaticAnalysisEngine(
                sastRuleNeo4jEngine, analysisRunService, workerClient,
                workerProperties, rulePackService, findingPersistenceService);

        AnalysisHandle handle = engine.submit(request());
        assertEquals(AnalysisEngineCodes.INTERNAL, handle.getEffectiveEngine());

        AnalysisResult result = engine.collect(handle.getAnalysisRunId());
        assertEquals(AnalysisCompleteness.PARTIAL, result.getCompleteness(),
                "compat 降级不得标 COMPLETE");
        assertEquals(AnalysisEngineCodes.INTERNAL, result.getEffectiveEngine());
        assertTrue(result.getWarnings().stream()
                .anyMatch(w -> "JAVA_DEEP_COMPAT_FALLBACK".equals(w.getCode())),
                "降级必须可观测（COMPAT_FALLBACK warning）");
    }

    private static AnalysisRequest request() {
        ScanExecutionContext ctx = ScanExecutionContext.builder()
                .taskId(42L)
                .projectId(7L)
                .revision("main")
                .engine(AnalysisEngineCodes.JAVA_DEEP)
                .language("java")
                .artifactPath("/tmp/demo-java")
                .timeoutSeconds(60)
                .scanOptions(new ScanOptions())
                .incrementalScanPlan(IncrementalScanPlan.fullScan("test"))
                .build();
        return AnalysisRequest.fromScanContext(ctx, ctx.getIncrementalScanPlan());
    }
}
