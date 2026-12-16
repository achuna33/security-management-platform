package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.SastSinkDedupGate;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.rule.SastRuleSchemaValidator;
import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintFindingKeys;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintTrackingCoordinator;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.finding.VulnerabilityAiConclusionBackupService;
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
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * CPG 通道（{@link SastRuleNeo4jEngine}）接入无损折叠闸门的回归（TODO-249）。
 *
 * <p>断言对象是落库入口 {@code FindingEvidencePersistenceService.persist} 被调用的次数与内容：
 * off / shadow / 未装配 = 接入前逐行落库；on = 同类型同链只落最强一条，且这条的判定与严重度
 * 不低于被折叠的任何一条。</p>
 */
class SastRuleNeo4jEngineSinkDedupTest {

    private static final int PROJECT_ID = 7;
    private static final long TASK_ID = 5L;

    private final SastRuleService sastRuleService = mock(SastRuleService.class);
    private final ProjectService projectService = mock(ProjectService.class);
    private final SastCallChainQueryService queryService = mock(SastCallChainQueryService.class);
    private final SastRuleSchemaValidator validator = mock(SastRuleSchemaValidator.class);
    private final TaintTrackingCoordinator taintCoordinator = mock(TaintTrackingCoordinator.class);
    private final FindingEvidencePersistenceService persistenceService =
            mock(FindingEvidencePersistenceService.class);
    /** 落库入口返回的漏洞 id：闸门以「返回了漏洞 id」认定漏洞行确实落库。 */
    private final AtomicLong vulnerabilityIds = new AtomicLong(500L);

    private final Map<Long, SastRule> rulesById = new LinkedHashMap<Long, SastRule>();
    private final Map<String, List<Map<String, Object>>> hitsByPattern =
            new LinkedHashMap<String, List<Map<String, Object>>>();
    /** 污点引擎的 legacy 判定表（qualified key → 是否到达）。 */
    private final Map<String, Boolean> taintVerdicts = new HashMap<String, Boolean>();

    /** 一次落库入口调用的摘要。 */
    private static final class Persisted {
        private final String ruleCode;
        private final FindingVerdict verdict;
        private final String severity;
        private final boolean vulnerabilityRow;

        Persisted(UnifiedFinding finding, boolean vulnerabilityRow) {
            this.ruleCode = finding.getRuleCode();
            this.verdict = finding.getProofStatus();
            this.severity = finding.getSeverity();
            this.vulnerabilityRow = vulnerabilityRow;
        }
    }

    // ------------------------------------------------------------ 夹具

    private SastRule rule(long id, String ruleType, String severity) {
        SastRule rule = new SastRule();
        rule.setId(id);
        rule.setRuleName("规则" + id);
        rule.setRuleType(ruleType);
        rule.setSeverity(severity);
        rule.setLanguage("java");
        String pattern = "sink" + id + "\\\\(";
        rule.setMethodSinkPattern(pattern);
        rule.setCallChainLimit(50);
        rulesById.put(id, rule);
        when(validator.resolveMethodSinkPattern(rule)).thenReturn(pattern);
        return rule;
    }

    /** 该规则的命中行（同一规则的所有行共用一次调用链查询结果）。 */
    private void hits(SastRule rule, Map<String, Object>... rows) throws IOException {
        String pattern = rule.getMethodSinkPattern();
        hitsByPattern.put(pattern, Arrays.asList(rows));
        when(queryService.queryCallChainsDetailed(eq(PROJECT_ID), eq(pattern), any(), any()))
                .thenReturn(new SastCallChainQueryResult(
                        Arrays.asList(rows), false, 1L, rows.length, rows.length, 50, 12, 50, 1));
    }

    /** 登记污点判定：true = PROVEN，false = NOT_REACHABLE；不登记 = 无轨迹（CANDIDATE）。 */
    private void taint(SastRule rule, Map<String, Object> row, Boolean hit) {
        if (hit == null) {
            return;
        }
        for (String key : DefaultEngineFindingFactory.legacyTaintLookupKeys(row)) {
            taintVerdicts.put(TaintFindingKeys.qualified(rule.getId(), key), hit);
        }
    }

    private SastRuleNeo4jEngine engine(SastSinkDedupGate.Mode mode) throws IOException {
        SastRuleNeo4jEngine engine = new SastRuleNeo4jEngine(
                sastRuleService,
                projectService,
                mock(VulnerabilityService.class),
                taintCoordinator,
                mock(CPGParserEngine.class),
                mock(ComponentVulnerabilityRepository.class),
                mock(ProjectComponentRepository.class),
                queryService,
                mock(SastScanProperties.class),
                mock(IncrementalSastFilter.class),
                mock(ScanStageExecutorService.class),
                validator,
                persistenceService,
                new TaintResumeStore(),
                mock(VulnerabilityAiConclusionBackupService.class));
        if (mode != null) {
            ReflectionTestUtils.setField(engine, "sinkDedupGate", SastSinkDedupGate.fixed(mode));
        }
        when(sastRuleService.getEnabledRulesForLanguage(anyString()))
                .thenReturn(new ArrayList<SastRule>(rulesById.values()));
        when(sastRuleService.getRuleById(any())).thenAnswer(invocation ->
                rulesById.get((Long) invocation.getArguments()[0]));
        when(projectService.getProjectEntityById((long) PROJECT_ID)).thenReturn(new Project());
        when(persistenceService.persist(any(), any(UnifiedFinding.class), any(), anyBoolean(), any()))
                .thenAnswer(invocation -> vulnerabilityIds.incrementAndGet());
        when(taintCoordinator.parse(eq(PROJECT_ID), anyMap())).thenReturn(taintVerdicts);
        return engine;
    }

    private SastRuleExecutionResult run(SastRuleNeo4jEngine engine) throws IOException {
        ScanExecutionContext ctx = ScanExecutionContext.builder()
                .taskId(TASK_ID).projectId((long) PROJECT_ID).language("java").build();
        return engine.executeForTaskDetailed(ctx, null);
    }

    private List<Persisted> persisted() {
        ArgumentCaptor<UnifiedFinding> findings = ArgumentCaptor.forClass(UnifiedFinding.class);
        ArgumentCaptor<Boolean> vulnerabilityRows = ArgumentCaptor.forClass(Boolean.class);
        verify(persistenceService, atLeast(0)).persist(
                any(), findings.capture(), any(), vulnerabilityRows.capture(), any());
        List<Persisted> result = new ArrayList<Persisted>();
        for (int i = 0; i < findings.getAllValues().size(); i++) {
            result.add(new Persisted(findings.getAllValues().get(i), vulnerabilityRows.getAllValues().get(i)));
        }
        return result;
    }

    private static List<String> ruleCodes(List<Persisted> persisted) {
        List<String> codes = new ArrayList<String>();
        for (Persisted item : persisted) {
            codes.add(item.ruleCode);
        }
        return codes;
    }

    // ------------------------------------------------------------ 链：Web.handle → Svc.call → HttpClient.execute@50
    // 漏洞主位置合成到调用点：com.x.Svc 第 50 行（与 DefaultEngineFindingFactoryCallSiteTest 同一口径）

    private static Map<String, Object> methodNode(String className, String name, String file,
                                                   Integer callSiteLine) {
        Map<String, Object> properties = new HashMap<String, Object>();
        properties.put("name", name);
        properties.put("className", className);
        properties.put("file", file);
        properties.put("logicalId", className + "." + name + "()");
        if (callSiteLine != null) {
            properties.put("callSiteLine", callSiteLine);
        }
        Map<String, Object> node = new HashMap<String, Object>();
        node.put("id", PROJECT_ID + "\u001f" + className + "." + name);
        node.put("name", name);
        node.put("properties", properties);
        return node;
    }

    private static Map<String, Object> web() {
        return methodNode("com.x.Web", "handle", "com/x/Web.java", null);
    }

    private static Map<String, Object> api() {
        return methodNode("com.x.Api", "invoke", "com/x/Api.java", null);
    }

    private static Map<String, Object> svc() {
        return methodNode("com.x.Svc", "call", "com/x/Svc.java", null);
    }

    private static Map<String, Object> sharedSink() {
        return methodNode("org.apache.http.client.HttpClient", "execute",
                "org/apache/http/client/HttpClient.java", 50);
    }

    @SafeVarargs
    private static Map<String, Object> chainRow(Map<String, Object>... nodes) {
        Map<String, Object> row = new HashMap<String, Object>();
        StringBuilder relationship = new StringBuilder();
        for (int i = 0; i < nodes.length; i++) {
            String variable = String.valueOf((char) ('a' + i));
            row.put(variable, nodes[i]);
            if (relationship.length() > 0) {
                relationship.append("->");
            }
            relationship.append(variable);
        }
        row.put("relationship", relationship.toString());
        return row;
    }

    // ------------------------------------------------------------ 用例

    @Test
    void onModeLandsOnlyTheStrongestHitOfTheSameChain() throws IOException {
        SastRule weaker = rule(11L, "SSRF", "HIGH");
        SastRule stronger = rule(12L, "SSRF", "HIGH");
        Map<String, Object> chain = chainRow(web(), svc(), sharedSink());
        hits(weaker, chain);
        hits(stronger, chain);
        taint(weaker, chain, null);
        taint(stronger, chain, Boolean.TRUE);

        SastRuleExecutionResult result = run(engine(SastSinkDedupGate.Mode.ON));

        List<Persisted> persisted = persisted();
        assertEquals(1, persisted.size(), "同类型同链只落一条");
        assertEquals("DEFAULT-12", persisted.get(0).ruleCode, "保留的是判定最强的一条，不是先遍历到的那条");
        assertEquals(FindingVerdict.PROVEN, persisted.get(0).verdict);
        assertTrue(persisted.get(0).vulnerabilityRow);
        assertEquals(1, result.getSinkRetainedIndex().sinkCount(), "保留行索引随引擎结果带给下游通道");
        assertEquals("ON", result.getStageMetrics().get("sinkDedupMode"));
        assertEquals(1, result.getStageMetrics().get("sinkDedupFoldedCount"));
    }

    @Test
    void offShadowAndMissingGateStillLandEveryHit() throws IOException {
        SastRule weaker = rule(11L, "SSRF", "HIGH");
        SastRule stronger = rule(12L, "SSRF", "HIGH");
        Map<String, Object> chain = chainRow(web(), svc(), sharedSink());
        hits(weaker, chain);
        hits(stronger, chain);
        taint(weaker, chain, null);
        taint(stronger, chain, Boolean.TRUE);

        List<Persisted> off = persistedAfter(engine(SastSinkDedupGate.Mode.OFF));
        assertEquals(new HashSet<String>(Arrays.asList("DEFAULT-11", "DEFAULT-12")), new HashSet<String>(ruleCodes(off)),
                "off：与接入前逐行一致");
        clearInvocations(persistenceService);

        SastRuleExecutionResult shadowResult = run(engine(SastSinkDedupGate.Mode.SHADOW));
        List<Persisted> shadow = persisted();
        assertEquals(2, shadow.size(), "shadow：判定照算但不执行折叠");
        assertTrue(shadow.get(0).vulnerabilityRow && shadow.get(1).vulnerabilityRow);
        assertEquals("SHADOW", shadowResult.getStageMetrics().get("sinkDedupMode"));
        assertEquals(1, shadowResult.getStageMetrics().get("sinkDedupFoldedCount"), "shadow 下计数是「若开启会折叠多少」，对拍用");
        assertEquals(1, shadowResult.getSinkRetainedIndex().sinkCount(),
                "shadow 的保留索引按「若开启会保留什么」模拟，下游通道的 shadow 对拍日志以此为准");
        clearInvocations(persistenceService);

        SastRuleExecutionResult missingGateResult = run(engine(null));
        assertEquals(2, persisted().size(), "闸门未装配：等价于 off");
        assertEquals("OFF", missingGateResult.getStageMetrics().get("sinkDedupMode"));
        assertEquals(0, missingGateResult.getStageMetrics().get("sinkDedupFoldedCount"));
    }

    private List<Persisted> persistedAfter(SastRuleNeo4jEngine engine) throws IOException {
        run(engine);
        return persisted();
    }

    @Test
    void negativeHitNeverSuppressesThePositiveRowBehindIt() throws IOException {
        // 「首个命中占位」的做法会在这里丢行：否定判定先到，后面 PROVEN 的同链命中被它挡掉
        SastRule negative = rule(11L, "SSRF", "HIGH");
        SastRule proven = rule(12L, "SSRF", "HIGH");
        Map<String, Object> chain = chainRow(web(), svc(), sharedSink());
        hits(negative, chain);
        hits(proven, chain);
        taint(negative, chain, Boolean.FALSE);
        taint(proven, chain, Boolean.TRUE);

        run(engine(SastSinkDedupGate.Mode.ON));

        List<Persisted> persisted = persisted();
        assertEquals(2, persisted.size());
        assertEquals("DEFAULT-11", persisted.get(0).ruleCode);
        assertEquals(FindingVerdict.NOT_REACHABLE, persisted.get(0).verdict);
        assertFalse(persisted.get(0).vulnerabilityRow, "否定判定照常只落证据");
        assertEquals("DEFAULT-12", persisted.get(1).ruleCode);
        assertEquals(FindingVerdict.PROVEN, persisted.get(1).verdict);
        assertTrue(persisted.get(1).vulnerabilityRow);
    }

    @Test
    void evidenceOnlyHitIsNeverTheAnchor() throws IOException {
        // 否定判定行不落漏洞行：它不能成为保留行，否则同链的 CANDIDATE 漏洞行会被折叠掉
        SastRule negative = rule(11L, "SSRF", "HIGH");
        SastRule candidate = rule(12L, "SSRF", "HIGH");
        Map<String, Object> chain = chainRow(web(), svc(), sharedSink());
        hits(negative, chain);
        hits(candidate, chain);
        taint(negative, chain, Boolean.FALSE);
        taint(candidate, chain, null);

        SastRuleExecutionResult result = run(engine(SastSinkDedupGate.Mode.ON));

        List<Persisted> persisted = persisted();
        assertEquals(Arrays.asList("DEFAULT-11", "DEFAULT-12"), ruleCodes(persisted));
        assertEquals(FindingVerdict.CANDIDATE, persisted.get(1).verdict);
        assertTrue(persisted.get(1).vulnerabilityRow, "它是这个 sink 上唯一的漏洞行，必须落");
        assertEquals(0, result.getStageMetrics().get("sinkDedupFoldedCount"));
    }

    @Test
    void multiPathHitsOnOneSinkAreBothLanded() throws IOException {
        SastRule viaWeb = rule(11L, "SSRF", "HIGH");
        SastRule viaApi = rule(12L, "SSRF", "HIGH");
        Map<String, Object> webChain = chainRow(web(), svc(), sharedSink());
        Map<String, Object> apiChain = chainRow(api(), svc(), sharedSink());
        hits(viaWeb, webChain);
        hits(viaApi, apiChain);
        taint(viaWeb, webChain, Boolean.TRUE);
        taint(viaApi, apiChain, Boolean.TRUE);

        SastRuleExecutionResult result = run(engine(SastSinkDedupGate.Mode.ON));

        List<Persisted> persisted = persisted();
        assertEquals(2, persisted.size(), "同一个 sink 的两条入口路径各是一条链，都要展示");
        assertEquals(1, result.getSinkRetainedIndex().sinkCount(), "索引按 sink 聚合，两条链都在同一 sink 下");
        assertEquals(0, result.getStageMetrics().get("sinkDedupFoldedCount"));
    }

    @Test
    void differentRuleTypesAreNotFolded() throws IOException {
        SastRule ssrf = rule(11L, "SSRF", "HIGH");
        SastRule xxe = rule(12L, "XXE", "HIGH");
        Map<String, Object> chain = chainRow(web(), svc(), sharedSink());
        hits(ssrf, chain);
        hits(xxe, chain);
        taint(ssrf, chain, Boolean.TRUE);
        taint(xxe, chain, Boolean.TRUE);

        run(engine(SastSinkDedupGate.Mode.ON));

        assertEquals(2, persisted().size());
    }

    @Test
    void retainedRowTakesTheHighestSeverityOfItsClass() throws IOException {
        SastRule provenLow = rule(11L, "SSRF", "LOW");
        SastRule candidateCritical = rule(12L, "SSRF", "CRITICAL");
        Map<String, Object> chain = chainRow(web(), svc(), sharedSink());
        hits(provenLow, chain);
        hits(candidateCritical, chain);
        taint(provenLow, chain, Boolean.TRUE);
        taint(candidateCritical, chain, null);

        run(engine(SastSinkDedupGate.Mode.ON));

        List<Persisted> persisted = persisted();
        assertEquals(1, persisted.size());
        assertEquals("DEFAULT-11", persisted.get(0).ruleCode, "判定优先：PROVEN 压过 CANDIDATE");
        assertEquals(FindingVerdict.PROVEN, persisted.get(0).verdict);
        assertEquals("CRITICAL", persisted.get(0).severity, "严重度取等价类最高：折叠不降低展示等级");
    }

    @Test
    void evaluationFailureOfOneRowBlocksNothing() throws IOException {
        SastRule candidate = rule(11L, "SSRF", "HIGH");
        SastRule proven = rule(12L, "SSRF", "HIGH");
        Map<String, Object> chain = chainRow(web(), svc(), sharedSink());
        Map<String, Object> malformed = new HashMap<String, Object>();
        malformed.put("relationship", "");
        hits(candidate, malformed, chain);
        hits(proven, chain);
        taint(candidate, chain, null);
        taint(proven, chain, Boolean.TRUE);

        SastRuleExecutionResult result = run(engine(SastSinkDedupGate.Mode.ON));

        List<Persisted> persisted = persisted();
        assertEquals(Collections.singletonList("DEFAULT-12"), ruleCodes(persisted),
                "坏行照旧记失败；好行的折叠与落库不受它影响");
        assertEquals(1, result.getPersistenceFailureCount());
    }

    // ------------------------------------------------------------ 保留行没落成时不丢行

    @Test
    void retainedRowThatFailsToPersistDoesNotTakeFoldedRowsWithIt() throws IOException {
        SastRule weaker = rule(11L, "SSRF", "HIGH");
        SastRule stronger = rule(12L, "SSRF", "HIGH");
        Map<String, Object> chain = chainRow(web(), svc(), sharedSink());
        hits(weaker, chain);
        hits(stronger, chain);
        taint(weaker, chain, null);
        taint(stronger, chain, Boolean.TRUE);
        SastRuleNeo4jEngine engine = engine(SastSinkDedupGate.Mode.ON);
        when(persistenceService.persist(any(),
                argThat(finding -> finding != null && "DEFAULT-12".equals(finding.getRuleCode())),
                any(), anyBoolean(), any()))
                .thenThrow(new IllegalStateException("模拟数据库写失败"));

        SastRuleExecutionResult result = run(engine);

        // 接入前这两行各自独立落库：保留行自己失败只影响它自己，这个 sink 上仍然要有漏洞行
        assertEquals(Arrays.asList("DEFAULT-12", "DEFAULT-11"), ruleCodes(persisted()),
                "被折叠的行回退为各自落库");
        assertEquals(1, result.getPersistenceFailureCount());
        assertEquals(1, result.getPersistedFindingCount());
        assertTrue(result.getSinkRetainedIndex().isEmpty(), "没落成的保留行不进下游索引：下游同 sink 的行不能被它吸收");
    }

    @Test
    void ruleLookupFailureStillLandsTheRowsBeforeIt() throws IOException {
        SastRule viaWeb = rule(11L, "SSRF", "HIGH");
        SastRule viaApi = rule(12L, "SSRF", "HIGH");
        hits(viaWeb, chainRow(web(), svc(), sharedSink()));
        hits(viaApi, chainRow(api(), svc(), sharedSink()));
        taint(viaWeb, chainRow(web(), svc(), sharedSink()), Boolean.TRUE);
        taint(viaApi, chainRow(api(), svc(), sharedSink()), Boolean.TRUE);
        SastRuleNeo4jEngine engine = engine(SastSinkDedupGate.Mode.ON);
        when(sastRuleService.getRuleById(12L)).thenThrow(new IllegalStateException("规则查询失败"));

        assertThrows(IllegalStateException.class, () -> run(engine));

        assertEquals(Collections.singletonList("DEFAULT-11"), ruleCodes(persisted()),
                "与接入前逐行落库一致：失败点之前的行已落，异常照旧抛出，其后的行不再处理");
    }
}
