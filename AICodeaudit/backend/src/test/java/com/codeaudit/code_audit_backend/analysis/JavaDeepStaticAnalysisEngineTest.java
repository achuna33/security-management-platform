package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.rule.JavaDeepRulePack;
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
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class JavaDeepStaticAnalysisEngineTest {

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

    @InjectMocks
    private JavaDeepStaticAnalysisEngine engine;

    @Test
    void fallsBackToCompatWhenWorkerDisabled() throws Exception {
        when(workerClient.remoteAvailable()).thenReturn(false);
        when(workerProperties.isFallbackToCompat()).thenReturn(true);
        when(rulePackService.buildEnabledRulePack()).thenReturn(JavaDeepRulePack.builder()
                .schemaVersion(JavaDeepRulePackService.SCHEMA_VERSION)
                .source("test")
                .version("test-rules")
                .rules(Collections.emptyList())
                .build());
        Map<Long, List<Map<String, Object>>> legacy = new HashMap<Long, List<Map<String, Object>>>();
        legacy.put(1L, Collections.<Map<String, Object>>singletonList(
                Collections.<String, Object>singletonMap("file", "Demo.java")));
        when(sastRuleNeo4jEngine.executeForTaskDetailed(
                any(ScanExecutionContext.class), any(IncrementalScanPlan.class)))
                .thenReturn(SastRuleExecutionResult.of("java", Collections.emptyList(), 0, legacy));

        ScanExecutionContext ctx = ScanExecutionContext.builder()
                .taskId(42L)
                .projectId(7L)
                .revision("main")
                .engine(AnalysisEngineCodes.JAVA_DEEP)
                .artifactPath("/tmp/demo.jar")
                .artifactSha256("abc")
                .scanOptions(new ScanOptions())
                .incrementalScanPlan(IncrementalScanPlan.fullScan("test"))
                .build();
        AnalysisRequest request = AnalysisRequest.fromScanContext(ctx, ctx.getIncrementalScanPlan());

        AnalysisHandle handle = engine.submit(request);

        assertEquals(AnalysisState.COMPLETED, handle.getState());
        assertEquals("test-rules", request.getModelPackVersion());
        assertTrue(request.getAnalyzerOptions().containsKey(JavaDeepRulePackService.OPTION_RULE_PACK));
        AnalysisResult result = engine.collect(request.getAnalysisRunId());
        assertNotNull(result);
        assertEquals(AnalysisEngineCodes.INTERNAL, handle.getEngine());
        assertEquals(AnalysisEngineCodes.JAVA_DEEP, handle.getRequestedEngine());
        assertEquals(AnalysisEngineCodes.INTERNAL, handle.getEffectiveEngine());
        assertEquals("JAVA_DEEP Worker 未启用或不可用", handle.getDegradedReason());
        assertEquals(AnalysisEngineCodes.INTERNAL, result.getEngine());
        assertEquals(AnalysisEngineCodes.JAVA_DEEP, result.getRequestedEngine());
        assertEquals(AnalysisEngineCodes.INTERNAL, result.getEffectiveEngine());
        assertEquals("JAVA_DEEP Worker 未启用或不可用", result.getDegradedReason());
        assertEquals("sast-neo4j-compat", result.getAnalyzerVersion());
        assertEquals("JAVA_DEEP_COMPAT_FALLBACK", result.getWarnings().get(0).getCode());
        assertEquals(1, result.getMetrics().getCandidateFindingCount());
        assertEquals("java", result.getMetrics().getStageMetrics().get("projectLanguage"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("selectedRuleCount"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("executedRuleCount"));
        verify(analysisRunService).start(eq(request), eq(AnalysisEngineCodes.INTERNAL));
        verify(analysisRunService).complete(any(AnalysisResult.class));
    }

    @Test
    void reportsOnlyImplementedJavaDeepCapabilities() {
        when(workerClient.remoteAvailable()).thenReturn(true);

        AnalysisCapabilities capabilities = engine.capabilities();

        assertTrue(capabilities.isSourceAnalysis());
        assertTrue(capabilities.isFlowSensitive());
        assertTrue(capabilities.isEvidencePath());
        assertTrue(capabilities.isFieldSensitive(), "Worker 已有实例字段流，应宣称 fieldSensitive");
        assertFalse(capabilities.isPointsTo());
        assertFalse(capabilities.isContextSensitive());
        assertFalse(capabilities.isBytecodeAnalysis());
        assertFalse(capabilities.isMixedArtifactAnalysis());
        assertFalse(capabilities.isIncremental());
        assertFalse(capabilities.isFrameworkModels());
    }

    @Test
    void marksRemoteFailureFallbackAsInternal() throws Exception {
        when(workerClient.remoteAvailable()).thenReturn(true);
        when(workerProperties.isFallbackToCompat()).thenReturn(true);
        when(rulePackService.buildEnabledRulePack()).thenReturn(JavaDeepRulePack.builder()
                .schemaVersion(JavaDeepRulePackService.SCHEMA_VERSION)
                .source("test")
                .version("test-rules")
                .rules(Collections.emptyList())
                .build());
        when(workerClient.submit(any(AnalysisRequest.class)))
                .thenReturn(AnalysisHandle.of("42:JAVA_DEEP:main", AnalysisEngineCodes.JAVA_DEEP, AnalysisState.RUNNING));
        when(workerClient.collectBlocking(eq("42:JAVA_DEEP:main"), any(AnalysisRequest.class), any()))
                .thenThrow(new IllegalStateException("worker unavailable"));
        when(sastRuleNeo4jEngine.executeForTaskDetailed(
                any(ScanExecutionContext.class), any(IncrementalScanPlan.class)))
                .thenReturn(SastRuleExecutionResult.of(
                        "java",
                        Collections.emptyList(),
                        0,
                        Collections.<Long, List<Map<String, Object>>>emptyMap()));

        ScanExecutionContext ctx = ScanExecutionContext.builder()
                .taskId(42L)
                .projectId(7L)
                .revision("main")
                .engine(AnalysisEngineCodes.JAVA_DEEP)
                .artifactPath("/tmp/demo.jar")
                .artifactSha256("abc")
                .scanOptions(new ScanOptions())
                .incrementalScanPlan(IncrementalScanPlan.fullScan("test"))
                .build();
        AnalysisRequest request = AnalysisRequest.fromScanContext(ctx, ctx.getIncrementalScanPlan());

        AnalysisHandle handle = engine.submit(request);
        AnalysisResult result = engine.collect(request.getAnalysisRunId());

        assertEquals(AnalysisEngineCodes.INTERNAL, handle.getEngine());
        assertEquals(AnalysisEngineCodes.JAVA_DEEP, handle.getRequestedEngine());
        assertEquals(AnalysisEngineCodes.INTERNAL, handle.getEffectiveEngine());
        assertEquals("worker unavailable", handle.getDegradedReason());
        assertEquals(AnalysisEngineCodes.INTERNAL, result.getEngine());
        assertEquals(AnalysisEngineCodes.JAVA_DEEP, result.getRequestedEngine());
        assertEquals(AnalysisEngineCodes.INTERNAL, result.getEffectiveEngine());
        assertEquals("worker unavailable", result.getDegradedReason());
        assertTrue(result.getWarnings().get(0).getMessage().contains("worker unavailable"));
        assertEquals("java", result.getMetrics().getStageMetrics().get("projectLanguage"));
        verify(analysisRunService).fail(eq(request), eq(AnalysisEngineCodes.JAVA_DEEP), any(Exception.class));
        verify(analysisRunService).start(eq(request), eq(AnalysisEngineCodes.INTERNAL));
    }

    @Test
    void persistsRemoteWorkerResults() throws Exception {
        when(workerClient.remoteAvailable()).thenReturn(true);
        when(rulePackService.buildEnabledRulePack()).thenReturn(JavaDeepRulePack.builder()
                .schemaVersion(JavaDeepRulePackService.SCHEMA_VERSION)
                .source("test")
                .version("test-rules")
                .rules(Collections.emptyList())
                .build());
        when(workerClient.submit(any(AnalysisRequest.class)))
                .thenReturn(AnalysisHandle.of("42:JAVA_DEEP:main", AnalysisEngineCodes.JAVA_DEEP, AnalysisState.RUNNING));
        Map<Long, List<Map<String, Object>>> legacy = new HashMap<Long, List<Map<String, Object>>>();
        legacy.put(7L, Collections.<Map<String, Object>>singletonList(
                Collections.<String, Object>singletonMap("file", "Demo.java")));
        when(workerClient.collectBlocking(eq("42:JAVA_DEEP:main"), any(AnalysisRequest.class), any()))
                .thenReturn(AnalysisResult.builder()
                        .analysisRunId("42:JAVA_DEEP:main")
                        .engine(AnalysisEngineCodes.JAVA_DEEP)
                        .state(AnalysisState.COMPLETED)
                        .legacyRuleResults(legacy)
                        .build());

        ScanExecutionContext ctx = ScanExecutionContext.builder()
                .taskId(42L)
                .projectId(7L)
                .revision("main")
                .engine(AnalysisEngineCodes.JAVA_DEEP)
                .artifactPath("/tmp/demo.jar")
                .artifactSha256("abc")
                .scanOptions(new ScanOptions())
                .incrementalScanPlan(IncrementalScanPlan.fullScan("test"))
                .build();
        AnalysisRequest request = AnalysisRequest.fromScanContext(ctx, ctx.getIncrementalScanPlan());

        AnalysisHandle handle = engine.submit(request);

        assertEquals(AnalysisState.COMPLETED, handle.getState());
        verify(findingPersistenceService).persist(eq(request), any(AnalysisResult.class));
        verify(analysisRunService).complete(any(AnalysisResult.class));
    }
}
