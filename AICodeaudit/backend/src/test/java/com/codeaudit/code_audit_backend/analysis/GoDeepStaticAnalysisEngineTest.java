package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.rule.GoDeepRulePack;
import com.codeaudit.code_audit_backend.analysis.rule.GoDeepRulePackService;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerProperties;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.scan.ArtifactDetectorScanResult;
import com.codeaudit.code_audit_backend.scan.ArtifactSimpleDetectorScanService;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.ArgumentCaptor;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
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
    void projectsWorkerFindingsIntoLegacyScanGroupsAndMetrics() throws Exception {
        when(workerClient.remoteAvailable()).thenReturn(true);
        when(workerProperties.isIncludeTests()).thenReturn(true);
        when(workerProperties.isIncludeGenerated()).thenReturn(false);
        when(workerProperties.getMaxCallDepth()).thenReturn(9);
        when(workerProperties.getMaxPathsPerFinding()).thenReturn(7);
        when(rulePackService.buildEnabledRulePack()).thenReturn(GoDeepRulePack.builder()
                .schemaVersion(GoDeepRulePackService.SCHEMA_VERSION)
                .source("test")
                .version("go-rules-test")
                .rules(Collections.emptyList())
                .build());
        when(workerClient.submit(any(AnalysisRequest.class)))
                .thenReturn(AnalysisHandle.of("42:GO_DEEP:main",
                        AnalysisEngineCodes.GO_DEEP, AnalysisState.QUEUED));
        UnifiedFinding finding = UnifiedFinding.builder()
                .findingKey("go-finding-1")
                .ruleCode("go-sql-injection")
                .title("Go SQL injection")
                .description("tainted query")
                .rulePattern("db.Query")
                .type("SQL_INJECTION")
                .severity("CRITICAL")
                .file("handler.go")
                .line(18)
                .methodName("runQuery")
                .proofStatus(FindingVerdict.PROVEN)
                .confidenceScore(0.91D)
                .build();
        // 引擎走带进度回调的三参数重载（bridge::tick）；桩只匹配两参数时严格桩会报参数不匹配
        when(workerClient.collectBlocking(eq("42:GO_DEEP:main"), any(AnalysisRequest.class), any()))
                .thenReturn(AnalysisResult.builder()
                        .analysisRunId("42:GO_DEEP:main")
                        .engine(AnalysisEngineCodes.GO_DEEP)
                        .state(AnalysisState.COMPLETED)
                        .findings(Collections.singletonList(finding))
                        .callGraph(Collections.<String, Object>emptyMap())
                        .metrics(AnalysisMetrics.builder().build())
                        .build());
        when(findingPersistenceService.persist(any(AnalysisRequest.class), any(AnalysisResult.class)))
                .thenReturn(1);

        GoDeepStaticAnalysisEngine engine = new GoDeepStaticAnalysisEngine(
                analysisRunService,
                workerClient,
                workerProperties,
                rulePackService,
                callGraphPersistenceService,
                findingPersistenceService,
                artifactSimpleDetectorScanService);
        ScanExecutionContext ctx = ScanExecutionContext.builder()
                .taskId(42L)
                .projectId(7L)
                .revision("main")
                .engine(AnalysisEngineCodes.GO_DEEP)
                .language("go")
                .artifactPath("/tmp/demo-go")
                .timeoutSeconds(600)
                .scanOptions(new ScanOptions())
                .incrementalScanPlan(IncrementalScanPlan.fullScan("test"))
                .build();
        AnalysisRequest request = AnalysisRequest.fromScanContext(ctx, ctx.getIncrementalScanPlan());

        AnalysisHandle handle = engine.submit(request);
        AnalysisResult result = engine.collect(handle.getAnalysisRunId());

        assertEquals(AnalysisState.COMPLETED, handle.getState());
        assertEquals(1, result.getLegacyRuleResults().size());
        List<Map<String, Object>> rows = result.getLegacyRuleResults().values().iterator().next();
        assertEquals(1, rows.size());
        assertEquals("go-sql-injection", rows.get(0).get("ruleCode"));
        assertEquals(Boolean.TRUE, rows.get(0).get("hit"));
        assertEquals(1, result.getMetrics().getRuleGroupCount());
        assertEquals(1, result.getMetrics().getCandidateFindingCount());
        assertEquals(1, result.getMetrics().getPersistedFindingCount());
        assertNotNull(request.getAnalyzerOptions().get(GoDeepRulePackService.OPTION_RULE_PACK));
        ArgumentCaptor<AnalysisRequest> submittedRequest = ArgumentCaptor.forClass(AnalysisRequest.class);
        verify(workerClient).submit(submittedRequest.capture());
        AnalysisRequest workerRequest = submittedRequest.getValue();
        assertEquals(GoDeepRulePackService.SCHEMA_VERSION,
                ((GoDeepRulePack) workerRequest.getAnalyzerOptions()
                        .get(GoDeepRulePackService.OPTION_RULE_PACK)).getSchemaVersion());
        @SuppressWarnings("unchecked")
        Map<String, Object> workerOptions = (Map<String, Object>) workerRequest
                .getAnalyzerOptions().get("options");
        assertEquals(Boolean.TRUE, workerOptions.get("includeTests"));
        assertEquals(Boolean.FALSE, workerOptions.get("includeGenerated"));
        assertEquals(9, workerOptions.get("maxCallDepth"));
        assertEquals(7, workerOptions.get("maxPathsPerFinding"));
        assertEquals(600, workerRequest.getResourceLimits().get("timeoutSeconds"));
        verify(callGraphPersistenceService).persist(
                eq(7L), eq("42:GO_DEEP:main"), any(Map.class));
        verify(analysisRunService).complete(any(AnalysisResult.class));
    }

    @Test
    void projectsFallbackDetectorFindingsIntoLegacyScanGroups() throws Exception {
        when(workerClient.remoteAvailable()).thenReturn(false);
        when(workerProperties.isFallbackToDetector()).thenReturn(true);
        when(rulePackService.buildEnabledRulePack()).thenReturn(GoDeepRulePack.builder()
                .schemaVersion(GoDeepRulePackService.SCHEMA_VERSION)
                .source("test")
                .version("go-rules-test")
                .rules(Collections.emptyList())
                .build());
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setSlink("go-command-injection");
        dto.setName("Go command injection");
        dto.setFile("handler.go");
        dto.setLine("12");
        dto.setMethodName("run");
        dto.setHit(Boolean.TRUE);
        dto.setProofStatus("PROVEN");
        dto.setFindingFingerprint("fallback-finding-1");
        when(artifactSimpleDetectorScanService.scanAndCollectDetailed(
                any(ScanExecutionContext.class), any(java.nio.file.Path.class),
                any(IncrementalScanPlan.class), any(List.class)))
                .thenAnswer(invocation -> {
                    @SuppressWarnings("unchecked")
                    List<VulnerabilityDTO> findings = invocation.getArgument(3);
                    findings.add(dto);
                    return ArtifactDetectorScanResult.empty();
                });
        when(findingPersistenceService.persist(any(AnalysisRequest.class), any(AnalysisResult.class)))
                .thenReturn(1);

        GoDeepStaticAnalysisEngine engine = new GoDeepStaticAnalysisEngine(
                analysisRunService,
                workerClient,
                workerProperties,
                rulePackService,
                callGraphPersistenceService,
                findingPersistenceService,
                artifactSimpleDetectorScanService);
        ScanExecutionContext ctx = ScanExecutionContext.builder()
                .taskId(42L)
                .projectId(7L)
                .revision("main")
                .engine(AnalysisEngineCodes.GO_DEEP)
                .language("go")
                .artifactPath("/tmp/demo-go")
                .scanOptions(new ScanOptions())
                .incrementalScanPlan(IncrementalScanPlan.fullScan("test"))
                .build();
        AnalysisRequest request = AnalysisRequest.fromScanContext(ctx, ctx.getIncrementalScanPlan());

        engine.submit(request);
        AnalysisResult result = engine.collect(request.getAnalysisRunId());

        assertEquals(1, result.getLegacyRuleResults().size());
        assertEquals(1, result.getMetrics().getCandidateFindingCount());
        assertEquals("go-command-injection",
                result.getLegacyRuleResults().values().iterator().next().get(0).get("ruleCode"));
        assertTrue(result.getWarnings().stream()
                .anyMatch(warning -> "GO_DEEP_COMPAT_FALLBACK".equals(warning.getCode())));
    }
}
