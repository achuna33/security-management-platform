package com.codeaudit.code_audit_backend.analysis;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Arrays;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Python 语言接入闭环：语言归一 / 引擎路由 / PYTHON_SAST 引擎码 / facts 信封映射。
 */
class PythonLanguageSupportTest {

    @Test
    void languageNormalizeAndAliases() {
        assertEquals(LanguageCodes.PYTHON, LanguageCodes.normalize("python"));
        assertEquals(LanguageCodes.PYTHON, LanguageCodes.normalize("Python"));
        assertEquals(LanguageCodes.PYTHON, LanguageCodes.normalize("py"));
        assertEquals(LanguageCodes.PYTHON, LanguageCodes.normalize("python语言"));
        assertTrue(LanguageCodes.isPython("python"));
        assertFalse(LanguageCodes.isPython("php"));
        assertEquals("Python", LanguageCodes.displayName("python"));
        assertTrue(LanguageCodes.compatibleRuleLanguages("python").contains("all"));
    }

    @Test
    void defaultEngineForPythonIsPythonSast() {
        assertEquals(AnalysisEngineCodes.PYTHON_SAST,
                AnalysisEngineLanguageSupport.defaultEngineForLanguage("python"));
        assertEquals("python",
                AnalysisEngineLanguageSupport.languageForEngine(AnalysisEngineCodes.PYTHON_SAST));
    }

    @Test
    void internalFastRedirectsToPythonSast() {
        assertEquals(AnalysisEngineCodes.PYTHON_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("INTERNAL_FAST", "python"));
        assertEquals(AnalysisEngineCodes.PYTHON_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage(null, "python"));
    }

    @Test
    void pythonSupportsOnlyPythonSast() {
        assertTrue(AnalysisEngineLanguageSupport.supports("PYTHON_SAST", "python"));
        assertTrue(AnalysisEngineLanguageSupport.supports("python", "python"));
        assertTrue(AnalysisEngineLanguageSupport.supports("CODEQL", "python"));
        assertFalse(AnalysisEngineLanguageSupport.supports("PHP_SAST", "python"));
        assertFalse(AnalysisEngineLanguageSupport.supports("PYTHON_SAST", "php"));
        assertFalse(AnalysisEngineLanguageSupport.supports("NODE_SAST", "python"));
        assertEquals("Python 内置引擎",
                AnalysisEngineLanguageSupport.displayEngine(AnalysisEngineCodes.PYTHON_SAST));
    }

    @Test
    void pythonSastIsSastEngine() {
        assertTrue(AnalysisEngineCodes.isPythonSast("python-sast"));
        assertTrue(AnalysisEngineCodes.isSastEngine(AnalysisEngineCodes.PYTHON_SAST));
        assertEquals(AnalysisEngineCodes.PYTHON_SAST, AnalysisEngineCodes.normalize("Python 内置引擎"));
    }

    private static Map<String, Object> sampleFacts() {
        Map<String, Object> traceStep = new LinkedHashMap<String, Object>();
        traceStep.put("kind", "source");
        traceStep.put("file", "app.py");
        traceStep.put("line", 10);
        traceStep.put("logicalId", "python:app.py#list_users");
        traceStep.put("expr", "request.args");
        Map<String, Object> sinkStep = new LinkedHashMap<String, Object>();
        sinkStep.put("kind", "sink");
        sinkStep.put("file", "app.py");
        sinkStep.put("line", 13);
        sinkStep.put("logicalId", "python:app.py#list_users");
        sinkStep.put("expr", "db.raw_query(sql)");
        Map<String, Object> finding = new LinkedHashMap<String, Object>();
        finding.put("ruleCode", "python-sql-injection-raw-execute");
        finding.put("type", "SQL_INJECTION");
        finding.put("severity", "high");
        finding.put("file", "app.py");
        finding.put("line", 13);
        finding.put("verdict", "PROVEN");
        finding.put("confidence", 1.0);
        finding.put("methodName", "python:app.py#list_users");
        finding.put("message", "SQL 注入：db.raw_query(sql)");
        finding.put("fix", "使用参数化查询");
        finding.put("sourceKind", "HTTP_PARAMETER");
        finding.put("trace", Arrays.asList(traceStep, sinkStep));
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("schemaVersion", "python-facts-v1");
        facts.put("findings", new ArrayList<Map<String, Object>>(Arrays.asList(finding)));
        facts.put("symbols", new ArrayList<>());
        facts.put("calls", new ArrayList<>());
        facts.put("parseErrors", new ArrayList<>());
        return facts;
    }

    @Test
    void factMapperMapsEnvelopeToUnifiedFinding() throws Exception {
        Map<String, Object> facts = sampleFacts();
        Map<String, Object> factsOut = PythonFactMapperAccess.extractFacts(facts);
        assertEquals("python-facts-v1", factsOut.get("schemaVersion"));
        AnalysisResult result = PythonFactMapperAccess.toResult("run-1", factsOut);
        assertEquals(AnalysisState.COMPLETED, result.getState());
        assertEquals("PYTHON_SAST", result.getEngine());
        assertEquals(1, result.getFindings().size());
        UnifiedFinding unified = result.getFindings().get(0);
        assertEquals("python-sql-injection-raw-execute", unified.getRuleCode());
        assertEquals(FindingVerdict.PROVEN, unified.getProofStatus());
        assertEquals("list_users", unified.getMethodName());
        assertEquals("SQL 注入：db.raw_query(sql)", unified.getTitle());
        assertEquals("使用参数化查询", unified.getRecommendation());
        assertNotNull(unified.getEvidence());
        assertEquals(2, unified.getEvidence().size());
        assertEquals("SOURCE", unified.getEvidence().get(0).getRole());
        assertEquals("SINK", unified.getEvidence().get(1).getRole());
        assertEquals("python:app.py#list_users", unified.getEvidence().get(0).getLogicalId());
    }

    /** 直接引用 python 包（同模块内可见），避免测试类引入生产包循环。 */
    private static final class PythonFactMapperAccess {
        static Map<String, Object> extractFacts(Map<String, Object> envelope) throws Exception {
            return com.codeaudit.code_audit_backend.analysis.python.PythonFactMapper.extractFacts(envelope);
        }

        static AnalysisResult toResult(String runId, Map<String, Object> facts) {
            return com.codeaudit.code_audit_backend.analysis.python.PythonFactMapper.toResult(runId, facts);
        }
    }

    @Test
    void sqlInjectionRequiresProvenForVulnerabilityRow() {
        UnifiedFinding proven = new UnifiedFinding();
        proven.setRuleCode("python-sql-injection-raw-execute");
        proven.setType("SQL_INJECTION");
        proven.setProofStatus(FindingVerdict.PROVEN);
        UnifiedFinding candidate = new UnifiedFinding();
        candidate.setRuleCode("python-sql-injection-raw-execute");
        candidate.setType("SQL_INJECTION");
        candidate.setProofStatus(FindingVerdict.CANDIDATE);
        assertTrue(com.codeaudit.code_audit_backend.analysis.python.PythonFindingPersistenceService
                .persistVulnerabilityRow(proven));
        assertFalse(com.codeaudit.code_audit_backend.analysis.python.PythonFindingPersistenceService
                .persistVulnerabilityRow(candidate));
    }
}
