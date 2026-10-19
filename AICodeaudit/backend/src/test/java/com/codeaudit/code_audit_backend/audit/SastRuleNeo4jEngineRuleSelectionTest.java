package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintFindingKeys;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintTrackingReport;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintTrackingCoordinator;
import com.codeaudit.code_audit_backend.analysis.rule.SastRuleSchemaValidator;
import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalSastFilter;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SastRuleNeo4jEngineRuleSelectionTest {

    @Mock
    private SastRuleService sastRuleService;
    @Mock
    private ProjectService projectService;
    @Mock
    private VulnerabilityService vulnerabilityService;
    @Mock
    private TaintTrackingCoordinator taintTrackingCoordinator;
    @Mock
    private CPGParserEngine cpgParserEngine;
    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private ProjectComponentRepository projectComponentRepository;
    @Mock
    private SastCallChainQueryService sastCallChainQueryService;
    @Mock
    private SastScanProperties sastScanProperties;
    @Mock
    private IncrementalSastFilter incrementalSastFilter;
    @Mock
    private ScanStageExecutorService scanStageExecutorService;
    @Mock
    private SastRuleSchemaValidator sastRuleSchemaValidator;
    @Mock
    private FindingEvidencePersistenceService findingEvidencePersistenceService;
    @Mock
    private TaintResumeStore taintResumeStore;
    @Mock
    private com.codeaudit.code_audit_backend.finding.VulnerabilityAiConclusionBackupService
            vulnerabilityAiConclusionBackupService;

    @InjectMocks
    private SastRuleNeo4jEngine engine;

    @Test
    void usesLanguageScopedRulesAndReportsActualQueryCount() throws Exception {
        SastRule javaRule = rule(11L, "java", "Runtime.exec");
        SastRule sharedRule = rule(12L, "all", "ProcessBuilder.start");
        when(sastRuleService.getEnabledRulesForLanguage("java字节码"))
                .thenReturn(Arrays.asList(javaRule, sharedRule));
        when(sastScanProperties.resolvedRuleParallelism()).thenReturn(1);
        when(sastRuleSchemaValidator.resolveMethodSinkPattern(javaRule))
                .thenReturn(javaRule.getMethodSinkPattern());
        when(sastRuleSchemaValidator.resolveMethodSinkPattern(sharedRule))
                .thenReturn(sharedRule.getMethodSinkPattern());
        when(sastCallChainQueryService.queryCallChainsDetailed(eq(7), anyString(), isNull(), isNull()))
                .thenReturn(queryResult(Collections.<Map<String, Object>>emptyList(), false));

        ScanExecutionContext context = ScanExecutionContext.builder()
                .taskId(42L)
                .projectId(7L)
                .language("Java bytecode")
                .build();

        SastRuleExecutionResult result = engine.executeForTaskDetailed(context, null);

        assertEquals("java字节码", result.getStageMetrics().get("projectLanguage"));
        assertEquals(2, result.getStageMetrics().get("selectedRuleCount"));
        assertEquals(2, result.getStageMetrics().get("executedRuleCount"));
        assertNotNull(result.getStageMetrics().get("ruleSetVersion"));
        @SuppressWarnings("unchecked")
        Map<String, Integer> ruleLanguages = (Map<String, Integer>) result.getStageMetrics().get("ruleLanguages");
        assertEquals(1, ruleLanguages.get("java"));
        assertEquals(1, ruleLanguages.get("all"));
        verify(sastRuleService).getEnabledRulesForLanguage("java字节码");
        verify(sastRuleService, never()).getEnabledRules();
        verify(sastCallChainQueryService, times(2)).queryCallChainsDetailed(eq(7), anyString(), isNull(), isNull());
        verify(sastCallChainQueryService).queryCallChainsDetailed(7, "Runtime.exec.*", null, null);
        verify(sastCallChainQueryService).queryCallChainsDetailed(7, "ProcessBuilder.start.*", null, null);
    }

    @Test
    void reportsRuleFailureAsPartialInsteadOfSilentSuccess() throws Exception {
        SastRule javaRule = rule(11L, "java", "Runtime.exec");
        when(sastRuleService.getEnabledRulesForLanguage("java"))
                .thenReturn(Collections.singletonList(javaRule));
        when(sastScanProperties.resolvedRuleParallelism()).thenReturn(1);
        when(sastRuleSchemaValidator.resolveMethodSinkPattern(javaRule))
                .thenReturn(javaRule.getMethodSinkPattern());
        when(sastCallChainQueryService.queryCallChainsDetailed(7, "Runtime.exec.*", null, null))
                .thenThrow(new IllegalStateException("neo4j query timeout"));

        SastRuleExecutionResult result = engine.executeForTaskDetailed(context(), null);

        assertEquals(AnalysisCompleteness.PARTIAL, result.getCompleteness());
        assertEquals(1, result.getFailedRuleCount());
        assertEquals(1, result.getTimedOutStageCount());
        assertEquals(0, result.getPersistedFindingCount());
        assertEquals("SAST_RULE_QUERY_TIMEOUT", result.getWarnings().get(0).getCode());
    }

    @Test
    void continuesAfterNthFindingPersistenceFailureAndReportsActualCount() throws Exception {
        SastRule javaRule = rule(11L, "java", "Runtime.exec");
        List<Map<String, Object>> rows = Arrays.asList(findingRow("1"), findingRow("2"), findingRow("3"));
        when(sastRuleService.getEnabledRulesForLanguage("java"))
                .thenReturn(Collections.singletonList(javaRule));
        when(sastRuleService.getRuleById(11L)).thenReturn(javaRule);
        when(sastScanProperties.resolvedRuleParallelism()).thenReturn(1);
        when(sastRuleSchemaValidator.resolveMethodSinkPattern(javaRule))
                .thenReturn(javaRule.getMethodSinkPattern());
        when(sastCallChainQueryService.queryCallChainsDetailed(7, "Runtime.exec.*", null, null))
                .thenReturn(queryResult(rows, false));
        when(taintTrackingCoordinator.parseDetailed(org.mockito.ArgumentMatchers.anyInt(),
                anyMap(), org.mockito.ArgumentMatchers.any())).thenReturn(null);
        Map<String, Boolean> provenVerdicts = new HashMap<String, Boolean>();
        for (Map<String, Object> row : rows) {
            for (String key : DefaultEngineFindingFactory.legacyTaintLookupKeys(row)) {
                provenVerdicts.put(key, Boolean.TRUE);
            }
        }
        when(taintTrackingCoordinator.parse(eq(7), anyMap())).thenReturn(provenVerdicts);
        when(projectService.getProjectEntityById(7L)).thenReturn(new Project());
        when(findingEvidencePersistenceService.persist(anyString(), any(UnifiedFinding.class), anyString(), eq(true), org.mockito.ArgumentMatchers.any()))
                .thenReturn(1L)
                .thenThrow(new IllegalStateException("db write failed"))
                .thenReturn(3L);

        SastRuleExecutionResult result = engine.executeForTaskDetailed(context(), null);

        assertEquals(AnalysisCompleteness.PARTIAL, result.getCompleteness());
        assertEquals(3, result.getCandidateFindingCount());
        assertEquals(2, result.getPersistedFindingCount());
        assertEquals(1, result.getPersistenceFailureCount());
        assertEquals("SAST_FINDING_PERSIST_FAILED", result.getWarnings().get(0).getCode());
        verify(findingEvidencePersistenceService, times(3))
                .persist(anyString(), any(UnifiedFinding.class), anyString(), eq(true), org.mockito.ArgumentMatchers.any());
    }

    @Test
    void reportsTruncatedQueryAsPartialWithDiagnostics() throws Exception {
        SastRule javaRule = rule(11L, "java", "Runtime.exec");
        List<Map<String, Object>> rows = Collections.singletonList(findingRow("1"));
        when(sastRuleService.getEnabledRulesForLanguage("java"))
                .thenReturn(Collections.singletonList(javaRule));
        when(sastRuleService.getRuleById(11L)).thenReturn(javaRule);
        when(sastScanProperties.resolvedRuleParallelism()).thenReturn(1);
        when(sastRuleSchemaValidator.resolveMethodSinkPattern(javaRule))
                .thenReturn(javaRule.getMethodSinkPattern());
        when(sastCallChainQueryService.queryCallChainsDetailed(7, "Runtime.exec.*", null, null))
                .thenReturn(queryResult(rows, true));
        when(taintTrackingCoordinator.parse(eq(7), anyMap())).thenReturn(Collections.emptyMap());
        when(projectService.getProjectEntityById(7L)).thenReturn(new Project());
        SastRuleExecutionResult result = engine.executeForTaskDetailed(context(), null);

        assertEquals(AnalysisCompleteness.PARTIAL, result.getCompleteness());
        assertEquals(1, result.getTruncatedResultCount());
        assertEquals("TAINT_QUERY_TRUNCATED", result.getWarnings().get(0).getCode());
        assertEquals(100, result.getWarnings().get(0).getDetails().get("limit"));
    }

    @Test
    void persistsOnlyTaintProvenSqlInjectionCandidates() throws Exception {
        SastRule sqlRule = rule(11L, "java", "java.sql.Statement.executeQuery");
        sqlRule.setRuleName("SQL注入检测");
        sqlRule.setRuleType("injection");
        List<Map<String, Object>> rows = Arrays.asList(findingRow("1"), findingRow("2"));
        Map<String, Boolean> verdicts = new HashMap<String, Boolean>();
        // legacy parse 键口径 = 落库查表键（file:method:line）；带 ruleId 前缀的 qualified 键
        // 是 structured report 口径，legacy 通道查不到
        verdicts.put("app.Controller:run:1", Boolean.TRUE);
        verdicts.put("app.Controller:run:2", Boolean.FALSE);

        when(sastRuleService.getEnabledRulesForLanguage("java"))
                .thenReturn(Collections.singletonList(sqlRule));
        when(sastRuleService.getRuleById(11L)).thenReturn(sqlRule);
        when(sastScanProperties.resolvedRuleParallelism()).thenReturn(1);
        when(sastRuleSchemaValidator.resolveMethodSinkPattern(sqlRule))
                .thenReturn(sqlRule.getMethodSinkPattern());
        when(sastCallChainQueryService.queryCallChainsDetailed(
                7, "java.sql.Statement.executeQuery.*", null, null)).thenReturn(queryResult(rows, false));
        when(taintTrackingCoordinator.parse(eq(7), anyMap())).thenReturn(verdicts);
        when(projectService.getProjectEntityById(7L)).thenReturn(new Project());
        SastRuleExecutionResult result = engine.executeForTaskDetailed(context(), null);

        assertEquals(2, result.getCandidateFindingCount());
        assertEquals(1, result.getPersistedFindingCount());
        ArgumentCaptor<UnifiedFinding> captor = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(findingEvidencePersistenceService)
                .persist(anyString(), captor.capture(), anyString(), eq(true), org.mockito.ArgumentMatchers.any());
        verify(findingEvidencePersistenceService)
                .persist(anyString(), any(UnifiedFinding.class), anyString(), eq(false), org.mockito.ArgumentMatchers.any());
        assertEquals(Integer.valueOf(1), captor.getValue().getLine());
        assertEquals("app.Controller", captor.getValue().getFile());
        assertEquals("run", captor.getValue().getMethodName());
        assertEquals(FindingVerdict.PROVEN, captor.getValue().getProofStatus());
    }

    @Test
    void persistsMissingClassPathAsInconclusiveWithItsReason() throws Exception {
        SastRule javaRule = rule(11L, "java", "Runtime.exec");
        List<Map<String, Object>> rows = Collections.singletonList(findingRow("1"));
        Map<String, FindingVerdict> verdicts = new HashMap<String, FindingVerdict>();
        Map<String, String> reasons = new HashMap<String, String>();
        String qualifiedKey = TaintFindingKeys.qualified(11L, "app.Controller:run:1");
        verdicts.put(qualifiedKey, FindingVerdict.INCONCLUSIVE);
        reasons.put(qualifiedKey, "缺少污点追踪所需的类源码或字节码: app.Controller.run");
        TaintTrackingReport report = new TaintTrackingReport(
                Collections.<String, Boolean>emptyMap(), verdicts, reasons, null);

        when(sastRuleService.getEnabledRulesForLanguage("java"))
                .thenReturn(Collections.singletonList(javaRule));
        when(sastRuleService.getRuleById(11L)).thenReturn(javaRule);
        when(sastScanProperties.resolvedRuleParallelism()).thenReturn(1);
        when(sastRuleSchemaValidator.resolveMethodSinkPattern(javaRule))
                .thenReturn(javaRule.getMethodSinkPattern());
        when(sastCallChainQueryService.queryCallChainsDetailed(7, "Runtime.exec.*", null, null))
                .thenReturn(queryResult(rows, false));
        when(taintTrackingCoordinator.parseDetailed(eq(7), anyMap(),
                org.mockito.ArgumentMatchers.any())).thenReturn(report);
        when(projectService.getProjectEntityById(7L)).thenReturn(new Project());

        engine.executeForTaskDetailed(context(), null);

        // 2026-10 verdict 闸门：INCONCLUSIVE（引擎局限，非漏洞结论）只落证据不落漏洞行——
        // 证据行仍完整携带 verdict 与断因，供前端证据页展示
        ArgumentCaptor<UnifiedFinding> captor = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(findingEvidencePersistenceService)
                .persist(anyString(), captor.capture(), anyString(), eq(false), org.mockito.ArgumentMatchers.any());
        assertEquals(FindingVerdict.INCONCLUSIVE, captor.getValue().getProofStatus());
        assertEquals(reasons.get(qualifiedKey), captor.getValue().getDegradationReason());
    }

    private ScanExecutionContext context() {
        return ScanExecutionContext.builder()
                .taskId(42L)
                .projectId(7L)
                .language("java")
                .build();
    }

    private Map<String, Object> findingRow(String line) {
        Map<String, Object> sourceProperties = new HashMap<String, Object>();
        sourceProperties.put("className", "app.Controller");
        sourceProperties.put("name", "run");
        sourceProperties.put("line", line);
        sourceProperties.put("logicalId", "app.Controller.run" + line + "()V");
        Map<String, Object> sourceNode = new HashMap<String, Object>();
        sourceNode.put("properties", sourceProperties);
        Map<String, Object> sinkProperties = new HashMap<String, Object>();
        sinkProperties.put("className", "java.lang.Runtime");
        sinkProperties.put("name", "exec");
        sinkProperties.put("line", "10" + line);
        sinkProperties.put("logicalId", "java.lang.Runtime.exec" + line + "(Ljava/lang/String;)V");
        Map<String, Object> sinkNode = new HashMap<String, Object>();
        sinkNode.put("properties", sinkProperties);
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", "x->z");
        row.put("x", sourceNode);
        row.put("z", sinkNode);
        return row;
    }

    private SastCallChainQueryResult queryResult(List<Map<String, Object>> rows, boolean truncated) {
        return new SastCallChainQueryResult(rows, truncated, 60L, rows.size(), rows.size(), 100, 12, 50);
    }

    private SastRule rule(Long id, String language, String pattern) {
        SastRule rule = new SastRule();
        rule.setId(id);
        rule.setRuleName("rule-" + id);
        rule.setRuleDescription("rule-" + id);
        rule.setLanguage(language);
        rule.setSeverity("HIGH");
        rule.setRuleType("TEST");
        rule.setPattern(pattern);
        rule.setMethodSinkPattern(pattern + ".*");
        rule.setRuleSchemaVersion(2);
        rule.setEnabled(true);
        return rule;
    }
}
