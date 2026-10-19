package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.rule.GoDeepRulePack;
import com.codeaudit.code_audit_backend.analysis.rule.GoDeepRulePackService;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerProperties;
import com.codeaudit.code_audit_backend.scan.ArtifactDetectorScanResult;
import com.codeaudit.code_audit_backend.scan.ArtifactSimpleDetectorScanService;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;

import java.lang.reflect.Method;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class GoDeepStaticAnalysisEngineTest {

    @Mock
    private AnalysisRunService analysisRunService;
    @Mock
    private GoDeepWorkerClient workerClient;
    @Mock
    private GoDeepWorkerProperties workerProperties;
    @Mock
    private GoDeepRulePackService rulePackService;
    @Mock
    private GoDeepCallGraphPersistenceService callGraphPersistenceService;
    @Mock
    private GoDeepFindingPersistenceService findingPersistenceService;
    @Mock
    private ArtifactSimpleDetectorScanService artifactSimpleDetectorScanService;

    @Test
    void capabilitiesStayAstHeuristicWithoutSsaClaims() {
        when(workerClient.remoteAvailable()).thenReturn(false);
        GoDeepStaticAnalysisEngine engine = engine();
        AnalysisCapabilities caps = engine.capabilities();
        assertEquals("AST_HEURISTIC", caps.getAnalysisLevel());
        assertFalse(caps.isIncremental());
        assertFalse(caps.isFrameworkModels());
        assertFalse(caps.isPointsTo());
        assertFalse(caps.isContextSensitive());
        assertTrue(caps.getLanguages().contains("go"));
    }

    @Test
    void detectorFallbackExposesDegradedReason() throws Exception {
        when(workerClient.remoteAvailable()).thenReturn(false);
        when(workerProperties.isFallbackToDetector()).thenReturn(true);
        when(workerProperties.isIncludeTests()).thenReturn(false);
        when(workerProperties.isIncludeGenerated()).thenReturn(false);
        when(workerProperties.getMaxCallDepth()).thenReturn(8);
        when(workerProperties.getMaxPathsPerFinding()).thenReturn(4);
        when(rulePackService.buildEnabledRulePack()).thenReturn(GoDeepRulePack.builder()
                .schemaVersion(GoDeepRulePackService.SCHEMA_VERSION)
                .source("test")
                .version("go-rules-test")
                .rules(Collections.emptyList())
                .build());
        when(artifactSimpleDetectorScanService.scanAndCollectDetailed(
                any(ScanExecutionContext.class), any(), any(IncrementalScanPlan.class), any()))
                .thenReturn(ArtifactDetectorScanResult.empty());
        when(findingPersistenceService.persist(any(AnalysisRequest.class), any(AnalysisResult.class)))
                .thenReturn(0);

        GoDeepStaticAnalysisEngine engine = engine();
        AnalysisHandle handle = engine.submit(request());
        assertEquals(AnalysisEngineCodes.INTERNAL, handle.getEffectiveEngine());
        assertEquals("GO_DEEP Worker 未启用或不可用", handle.getDegradedReason());

        AnalysisResult result = engine.collect(handle.getAnalysisRunId());
        assertEquals("PATTERN", result.getAnalysisLevel());
        assertEquals("GO_DEEP Worker 未启用或不可用", result.getDegradedReason());
        // 回归（2026-10 修复）：降级即覆盖不完整——detector 文本级 ≠ 原生 Worker 深度分析，
        // 标 COMPLETE 会让下游把 fallback 当完整覆盖（自动关闭闸门被打开 = 误关闭）
        assertEquals(AnalysisCompleteness.PARTIAL, result.getCompleteness(),
                "fallback 降级不得标 COMPLETE");
        assertTrue(result.getWarnings().stream()
                .anyMatch(w -> "GO_DEEP_COMPAT_FALLBACK".equals(w.getCode())));

        AnalysisStatus status = engine.query(handle.getAnalysisRunId());
        assertEquals("GO_DEEP Worker 未启用或不可用", status.getDegradedReason());
        assertEquals(AnalysisEngineCodes.INTERNAL, status.getEffectiveEngine());
        assertNotNull(status.getWarnings());
    }

    @Test
    void legacyRowKeepsScoreBreakdownAndChains() throws Exception {
        Map<String, Object> breakdown = new LinkedHashMap<String, Object>();
        breakdown.put("formula", "go-deep");
        breakdown.put("score", Double.valueOf(1.0d));
        UnifiedFinding finding = UnifiedFinding.builder()
                .findingKey("go-1")
                .ruleCode("go-sql-injection")
                .proofStatus(FindingVerdict.PROVEN)
                .confidenceScore(1.0d)
                .scoreBreakdown(breakdown)
                .chains(Collections.singletonList(Collections.singletonMap("totalHops", 1)))
                .build();
        Method method = GoDeepStaticAnalysisEngine.class.getDeclaredMethod("toLegacyRow", UnifiedFinding.class);
        method.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, Object> row = (Map<String, Object>) method.invoke(null, finding);
        assertEquals(breakdown, row.get("scoreBreakdown"));
        assertNotNull(row.get("chains"));
    }

    private GoDeepStaticAnalysisEngine engine() {
        return new GoDeepStaticAnalysisEngine(
                analysisRunService,
                workerClient,
                workerProperties,
                rulePackService,
                callGraphPersistenceService,
                findingPersistenceService,
                artifactSimpleDetectorScanService);
    }

    private static AnalysisRequest request() {
        ScanExecutionContext ctx = ScanExecutionContext.builder()
                .taskId(42L)
                .projectId(7L)
                .revision("main")
                .engine(AnalysisEngineCodes.GO_DEEP)
                .language("go")
                .artifactPath("/tmp/demo-go")
                .timeoutSeconds(60)
                .scanOptions(new ScanOptions())
                .incrementalScanPlan(IncrementalScanPlan.fullScan("test"))
                .build();
        return AnalysisRequest.fromScanContext(ctx, ctx.getIncrementalScanPlan());
    }
}
