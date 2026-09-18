package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.framework.JavaFrameworkModelPackService;
import com.codeaudit.code_audit_backend.audit.SastRuleExecutionResult;
import com.codeaudit.code_audit_backend.audit.SastRuleNeo4jEngine;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.codeaudit.code_audit_backend.scan.ScanCancelledException;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class InternalFastStaticAnalysisEngineTest {

    @Mock
    private SastRuleNeo4jEngine sastRuleNeo4jEngine;
    @Mock
    private AnalysisRunService analysisRunService;

    @InjectMocks
    private InternalFastStaticAnalysisEngine engine;

    @Test
    void persistsDefaultRuleSelectionMetricsWithAnalysisResult() throws Exception {
        SastRule rule = new SastRule();
        rule.setId(9L);
        rule.setRuleName("java-rule");
        rule.setLanguage("java");
        rule.setSeverity("HIGH");
        rule.setRuleType("TEST");
        rule.setPattern("Runtime.exec");
        rule.setEnabled(true);
        SastRuleExecutionResult execution = SastRuleExecutionResult.of(
                "java",
                Collections.singletonList(rule),
                1,
                Collections.<Long, List<Map<String, Object>>>emptyMap());
        when(sastRuleNeo4jEngine.executeForTaskDetailed(any(ScanExecutionContext.class), any()))
                .thenReturn(execution);

        ScanExecutionContext context = ScanExecutionContext.builder()
                .taskId(42L)
                .projectId(7L)
                .revision("main")
                .engine(AnalysisEngineCodes.INTERNAL_FAST)
                .language("java")
                .build();
        AnalysisRequest request = AnalysisRequest.fromScanContext(context, null);

        engine.submit(request);
        AnalysisResult result = engine.collect(request.getAnalysisRunId());

        assertEquals("java", result.getMetrics().getStageMetrics().get("projectLanguage"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("selectedRuleCount"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("executedRuleCount"));
        assertNotNull(result.getMetrics().getStageMetrics().get("ruleVersions"));
        verify(analysisRunService).complete(result);
    }

    @Test
    void exposesPartialCompletenessAndActualPersistenceMetrics() throws Exception {
        Map<String, Object> finding = new HashMap<String, Object>();
        finding.put("relationship", "x");
        Map<Long, List<Map<String, Object>>> legacy = Collections.singletonMap(
                9L, Collections.singletonList(finding));
        AnalysisWarning warning = AnalysisWarning.builder()
                .code("SAST_FINDING_PERSIST_FAILED")
                .message("db write failed")
                .stage("PERSIST")
                .count(1)
                .build();
        SastRuleExecutionResult execution = SastRuleExecutionResult.detailed(
                "java",
                Collections.<SastRule>emptyList(),
                1,
                legacy,
                0,
                0,
                0,
                0,
                1,
                0,
                Collections.singletonList(warning));
        when(sastRuleNeo4jEngine.executeForTaskDetailed(any(ScanExecutionContext.class), any()))
                .thenReturn(execution);

        ScanExecutionContext context = ScanExecutionContext.builder()
                .taskId(42L)
                .projectId(7L)
                .engine(AnalysisEngineCodes.INTERNAL_FAST)
                .language("java")
                .build();
        AnalysisRequest request = AnalysisRequest.fromScanContext(context, null);

        engine.submit(request);
        AnalysisResult result = engine.collect(request.getAnalysisRunId());

        assertEquals(AnalysisCompleteness.PARTIAL, result.getCompleteness());
        assertEquals(1, result.getMetrics().getCandidateFindingCount());
        assertEquals(0, result.getMetrics().getPersistedFindingCount());
        assertEquals(1, result.getMetrics().getPersistenceFailureCount());
        assertEquals("db write failed", result.getDegradedReason());
    }

    @Test
    void doesNotAdvertiseFrameworkModelsWithoutAModelPack() {
        AnalysisCapabilities capabilities = engine.capabilities();
        assertFalse(capabilities.isFrameworkModels(),
                "默认引擎不得在无版本化框架模型包时静态宣称 frameworkModels=true");
        assertTrue(capabilities.isCancellation(),
                "取消已接到 SAST 检查点后才允许宣称 cancellation=true");
    }

    @Test
    void advertisesFrameworkModelsWhenPackIsEnabledAndHealthy() {
        InternalFastStaticAnalysisEngine withPack = new InternalFastStaticAnalysisEngine(
                sastRuleNeo4jEngine, analysisRunService, new JavaFrameworkModelPackService());
        assertTrue(withPack.capabilities().isFrameworkModels());
        InternalFastStaticAnalysisEngine withoutPack = new InternalFastStaticAnalysisEngine(
                sastRuleNeo4jEngine, analysisRunService, JavaFrameworkModelPackService.disabled());
        assertFalse(withoutPack.capabilities().isFrameworkModels());
    }

    @Test
    void cancelDuringExecuteDoesNotCompleteOrCache() throws Exception {
        ScanExecutionContext context = ScanExecutionContext.builder()
                .taskId(42L)
                .projectId(7L)
                .engine(AnalysisEngineCodes.INTERNAL_FAST)
                .language("java")
                .build();
        final AnalysisRequest request = AnalysisRequest.fromScanContext(context, null);
        when(sastRuleNeo4jEngine.executeForTaskDetailed(any(ScanExecutionContext.class), any()))
                .thenAnswer(invocation -> {
                    ScanExecutionContext ctx = invocation.getArgument(0);
                    engine.cancel(request.getAnalysisRunId());
                    ctx.getProgressReporter().checkCancelled();
                    return SastRuleExecutionResult.of("java", Collections.<SastRule>emptyList(), 0,
                            Collections.<Long, List<Map<String, Object>>>emptyMap());
                });

        assertThrows(ScanCancelledException.class, new org.junit.jupiter.api.function.Executable() {
            @Override
            public void execute() throws Throwable {
                engine.submit(request);
            }
        });
        verify(analysisRunService).cancel(eq(request), eq(AnalysisEngineCodes.INTERNAL_FAST), anyString());
        verify(analysisRunService, never()).complete(any(AnalysisResult.class));
    }

    @Test
    void collectFallsBackToPersistedAnalysisRun() {
        AnalysisRun run = new AnalysisRun();
        run.setAnalysisRunId("persisted-run");
        run.setStatus(AnalysisRun.RunStatus.COMPLETED);
        AnalysisResult persisted = AnalysisResult.completed(
                "persisted-run", AnalysisEngineCodes.INTERNAL_FAST, "FAST", null, 9L);
        when(analysisRunService.find("persisted-run")).thenReturn(Optional.of(run));
        when(analysisRunService.toResult(run)).thenReturn(persisted);

        AnalysisResult collected = engine.collect("persisted-run");
        assertEquals("persisted-run", collected.getAnalysisRunId());
        assertEquals(AnalysisState.COMPLETED, collected.getState());
    }
}
