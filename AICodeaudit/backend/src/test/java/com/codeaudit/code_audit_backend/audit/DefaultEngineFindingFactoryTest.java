package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.cpg.taint.ChainTrace;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintConfidencePolicy;
import com.codeaudit.code_audit_backend.entity.SastRule;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class DefaultEngineFindingFactoryTest {

    @Test
    void usesCallChainEntryAsPrimaryLocationAndBuildsReplayableEvidence() {
        UnifiedFinding finding = create(rule(null), row("12", "91", "service.clean()V"), Boolean.TRUE, null, false);

        assertEquals(FindingVerdict.PROVEN, finding.getProofStatus());
        assertEquals("app.Controller", finding.getFile());
        assertEquals(Integer.valueOf(12), finding.getLine());
        assertEquals("entry", finding.getMethodName());
        assertEquals("SOURCE", finding.getEvidence().get(0).getRole());
        assertEquals("SINK", finding.getEvidence().get(finding.getEvidence().size() - 1).getRole());
        assertEquals("neo4j-callgraph+taint-v2", finding.getAlgorithmVersion());
        assertEquals(64, finding.getFindingKey().length());
    }

    @Test
    void sanitizerNameHeuristicCannotOverrideTaintVerdict() {
        SastRule sanitizedRule = rule("service\\.clean");
        UnifiedFinding heuristic = create(
                sanitizedRule, row("12", "91", "service.clean()V"), Boolean.TRUE, null, false);
        UnifiedFinding sanitized = DefaultEngineFindingFactory.createWithVerdict(
                7L, 42L, "INTERNAL_FAST", "semantic-taint-v2", sanitizedRule, "java.sql.*",
                row("12", "91", "service.clean()V"), FindingVerdict.SANITIZED, null, false);
        UnifiedFinding notReachable = create(
                rule(null), row("12", "91", "service.forward()V"), Boolean.FALSE, null, false);
        UnifiedFinding candidate = create(
                rule(null), row("12", "91", "service.forward()V"), null, null, false);
        UnifiedFinding inconclusive = create(
                rule(null), row("12", "91", "service.forward()V"), null, "调用图缺失", false);

        assertEquals(FindingVerdict.PROVEN, heuristic.getProofStatus());
        assertEquals("SANITIZER_HEURISTIC", heuristic.getEvidence().get(1).getKind());
        assertEquals(Boolean.TRUE, heuristic.getEvidence().get(1).getAttributes().get("legacyHeuristic"));
        assertEquals(FindingVerdict.SANITIZED, sanitized.getProofStatus());
        assertEquals("TAINT_BREAK", sanitized.getEvidence().get(1).getKind());
        assertEquals(FindingVerdict.NOT_REACHABLE, notReachable.getProofStatus());
        assertEquals(FindingVerdict.CANDIDATE, candidate.getProofStatus());
        assertEquals(FindingVerdict.INCONCLUSIVE, inconclusive.getProofStatus());
        assertEquals("调用图缺失", inconclusive.getDegradationReason());
    }

    @Test
    void fingerprintIgnoresLineAndEngineButChangesWithSemanticPath() {
        UnifiedFinding first = create(rule(null), row("12", "91", "service.forward()V"), Boolean.TRUE, null, false);
        UnifiedFinding moved = DefaultEngineFindingFactory.create(
                7L, 42L, "ANOTHER_ENGINE", "other-algorithm", rule(null), "java.sql.*",
                row("120", "910", "service.forward()V"), Boolean.TRUE, null, false);
        UnifiedFinding differentPath = create(
                rule(null), row("12", "91", "service.other()V"), Boolean.TRUE, null, false);

        assertEquals(first.getFindingKey(), moved.getFindingKey());
        assertNotEquals(first.getFindingKey(), differentPath.getFindingKey());
        assertNull(first.getDegradationReason());
    }

    @Test
    void scoreBreakdownRidesIntoTheFindingWhenProvided() {
        TaintConfidencePolicy.ChainTraceSummary summary =
                TaintConfidencePolicy.ChainTraceSummary.merge(null, null);
        ChainTrace trace = new ChainTrace(1L, "service.forward:91", 2);
        trace.markHopPropagated();
        trace.markBroken(1);
        summary = TaintConfidencePolicy.ChainTraceSummary.merge(summary, trace);
        TaintConfidencePolicy.ScoreBreakdown breakdown = TaintConfidencePolicy.decompose(summary);

        UnifiedFinding finding = DefaultEngineFindingFactory.createWithVerdict(
                7L, 42L, "INTERNAL_FAST", "neo4j-callgraph+taint-v2", rule(null), "java.sql.*",
                row("12", "91", "service.forward()V"), FindingVerdict.NOT_REACHABLE, null, false,
                breakdown.getScore(), breakdown);

        assertEquals(Double.valueOf(breakdown.getScore()), finding.getConfidenceScore());
        assertEquals(breakdown.getScore(), finding.getScoreBreakdown().get("score"));
        assertEquals(50d, finding.getScoreBreakdown().get("basePercent"));
        assertEquals(false, finding.getScoreBreakdown().get("sinkConfirmed"));

        UnifiedFinding noBreakdown = DefaultEngineFindingFactory.createWithVerdict(
                7L, 42L, "INTERNAL_FAST", "neo4j-callgraph+taint-v2", rule(null), "java.sql.*",
                row("12", "91", "service.forward()V"), FindingVerdict.CANDIDATE, null, false);
        assertNull(noBreakdown.getScoreBreakdown());
    }

    @Test
    void missingStructuredTaintVerdictWithFailureIsInconclusive() {
        UnifiedFinding finding = DefaultEngineFindingFactory.createWithVerdict(
                7L, 42L, "INTERNAL_FAST", "neo4j-callgraph+taint-v2", rule(null), "java.sql.*",
                row("12", "91", "service.forward()V"), null, "污点分析器超时", false);

        assertEquals(FindingVerdict.INCONCLUSIVE, finding.getProofStatus());
        assertEquals("污点分析器超时", finding.getDegradationReason());
    }

    @Test
    void singleNodePathBuildsSourceAndSinkEvidenceWithoutFailing() {
        Map<String, Object> single = new HashMap<String, Object>();
        single.put("relationship", "a");
        single.put("a", node("app.LocalJob", "run", "37", "app.LocalJob.run()V"));
        single.put("localTaintVerdict", "PROVEN");
        single.put("localTaintReason", "Source 已到达本方法 Sink 危险参数槽位");
        single.put("localSinkLine", Integer.valueOf(41));

        UnifiedFinding finding = DefaultEngineFindingFactory.createWithVerdict(
                7L, 42L, "INTERNAL_FAST", "neo4j-callgraph+taint-v2", rule(null), "app.LocalJob.run.*",
                single, FindingVerdict.PROVEN, null, false);

        assertEquals("app.LocalJob", finding.getFile());
        assertEquals(Integer.valueOf(41), finding.getLine());
        assertEquals(2, finding.getEvidence().size());
        assertEquals("SOURCE", finding.getEvidence().get(0).getRole());
        assertEquals("SINK", finding.getEvidence().get(1).getRole());
        assertEquals("app.LocalJob.run()V", finding.getEvidence().get(1).getLogicalId());
        assertEquals(Integer.valueOf(37), finding.getEvidence().get(0).getLine());
        assertEquals(Integer.valueOf(41), finding.getEvidence().get(1).getLine());
        assertEquals("METHOD_LOCAL_SOURCE",
                finding.getEvidence().get(0).getAttributes().get("sourceProvenance"));
        assertEquals(Boolean.TRUE,
                finding.getEvidence().get(1).getAttributes().get("localMethodAnalysis"));
        assertNull(finding.getDegradationReason());
    }

    @Test
    void taintLookupKeysFallBackToEngineClassNameKeyWhenFileDiffers() {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", "x");
        row.put("x", node("app.Controller", "entry", "12", "app.Controller.entry()V"));
        // 节点带 file 路径属性时，与引擎记录用的 className 键不同，需两个候选键
        Map<String, Object> sourceProperties = sourceNodeProperties(row);
        sourceProperties.put("file", "src/main/java/app/Controller.java");

        List<String> keys = DefaultEngineFindingFactory.legacyTaintLookupKeys(row);

        assertEquals(Arrays.asList(
                "src/main/java/app/Controller.java:entry:12", "app.Controller:entry:12"), keys);
        assertEquals("src/main/java/app/Controller.java:entry:12",
                DefaultEngineFindingFactory.legacyTaintLookupKey(row));
    }

    @Test
    void taintLookupKeysStaySingleWhenFileMatchesOrAbsent() {
        // node() 只放 className、无 file：file 回退为 className，仅产出单键（历史行为不变）
        assertEquals(Collections.singletonList("app.Controller:entry:12"),
                DefaultEngineFindingFactory.legacyTaintLookupKeys(row("12", "91", "service.clean()V")));
        // file 与 className 相同：同样只产出单键
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", "x");
        row.put("x", node("app.Controller", "entry", "12", "app.Controller.entry()V"));
        sourceNodeProperties(row).put("file", "app.Controller");
        assertEquals(Collections.singletonList("app.Controller:entry:12"),
                DefaultEngineFindingFactory.legacyTaintLookupKeys(row));
    }

    private static Map<String, Object> sourceNodeProperties(Map<String, Object> row) {
        Map<?, ?> node = (Map<?, ?>) row.get("x");
        return (Map<String, Object>) node.get("properties");
    }

    private UnifiedFinding create(SastRule rule,
                                  Map<String, Object> row,
                                  Boolean hit,
                                  String failure,
                                  boolean truncated) {
        return DefaultEngineFindingFactory.create(
                7L, 42L, "INTERNAL_FAST", "neo4j-callgraph+taint-v2",
                rule, "java.sql.*", row, hit, failure, truncated);
    }

    private SastRule rule(String sanitizerPattern) {
        SastRule rule = new SastRule();
        rule.setId(11L);
        rule.setRuleName("SQL 注入");
        rule.setRuleDescription("tainted data reaches SQL sink");
        rule.setLanguage("java");
        rule.setSeverity("HIGH");
        rule.setRuleType("SQL_INJECTION");
        rule.setPattern("java.sql.*");
        rule.setMethodSinkPattern("java.sql.*");
        rule.setSourcePattern("controller.*");
        rule.setSanitizerPattern(sanitizerPattern);
        rule.setRuleSchemaVersion(2);
        rule.setEnabled(true);
        return rule;
    }

    private Map<String, Object> row(String sourceLine, String sinkLine, String middleLogicalId) {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", "x->y->z");
        row.put("x", node("app.Controller", "entry", sourceLine, "app.Controller.entry()V"));
        row.put("y", node("service.Flow", "forward", "50", middleLogicalId));
        row.put("z", node("java.sql.Statement", "executeQuery", sinkLine,
                "java.sql.Statement.executeQuery(Ljava/lang/String;)V"));
        return row;
    }

    private Map<String, Object> node(String file, String method, String line, String logicalId) {
        Map<String, Object> properties = new HashMap<String, Object>();
        properties.put("className", file);
        properties.put("name", method);
        properties.put("line", line);
        properties.put("logicalId", logicalId);
        Map<String, Object> node = new HashMap<String, Object>();
        node.put("properties", properties);
        return node;
    }
}
