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
 * C/C++ 语言接入闭环：语言归一 / 引擎路由 / CPP_SAST 引擎码 / facts 信封映射。
 */
class CppLanguageSupportTest {

    @Test
    void languageNormalizeAndAliases() {
        assertEquals(LanguageCodes.CPP, LanguageCodes.normalize("cpp"));
        assertEquals(LanguageCodes.CPP, LanguageCodes.normalize("C++"));
        assertEquals(LanguageCodes.CPP, LanguageCodes.normalize("c"));
        assertEquals(LanguageCodes.CPP, LanguageCodes.normalize("cxx"));
        assertEquals(LanguageCodes.CPP, LanguageCodes.normalize("cplusplus"));
        assertEquals(LanguageCodes.CPP, LanguageCodes.normalize("c/c++"));
        assertEquals(LanguageCodes.CPP, LanguageCodes.normalize("c语言"));
        assertTrue(LanguageCodes.isCpp("cpp"));
        assertFalse(LanguageCodes.isCpp("csharp"));
        assertFalse(LanguageCodes.isCpp("java"));
        assertEquals("C/C++", LanguageCodes.displayName("cpp"));
        assertTrue(LanguageCodes.compatibleRuleLanguages("cpp").contains("all"));
        assertTrue(LanguageCodes.compatibleRuleLanguages("cpp").contains("c"));
    }

    @Test
    void defaultEngineForCppIsCppSastNotInternal() {
        // fail-open 闸门：cpp 语言引擎未设时必须路由 CPP_SAST，绝不能回落 INTERNAL（Java 规则）
        assertEquals(AnalysisEngineCodes.CPP_SAST,
                AnalysisEngineLanguageSupport.defaultEngineForLanguage("cpp"));
        assertEquals("cpp",
                AnalysisEngineLanguageSupport.languageForEngine(AnalysisEngineCodes.CPP_SAST));
    }

    @Test
    void internalFastRedirectsToCppSast() {
        assertEquals(AnalysisEngineCodes.CPP_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("INTERNAL_FAST", "cpp"));
        assertEquals(AnalysisEngineCodes.CPP_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage(null, "c++"));
    }

    @Test
    void cppSupportsOnlyCppSast() {
        assertTrue(AnalysisEngineLanguageSupport.supports("CPP_SAST", "cpp"));
        assertTrue(AnalysisEngineLanguageSupport.supports("cpp-sast", "c"));
        assertFalse(AnalysisEngineLanguageSupport.supports("INTERNAL", "cpp"));
        assertFalse(AnalysisEngineLanguageSupport.supports("JAVA_DEEP", "cpp"));
        assertFalse(AnalysisEngineLanguageSupport.supports("CODEQL", "cpp"));
        assertFalse(AnalysisEngineLanguageSupport.supports("CPP_SAST", "java"));
        assertEquals("C/C++ 内置引擎",
                AnalysisEngineLanguageSupport.displayEngine(AnalysisEngineCodes.CPP_SAST));
    }

    @Test
    void cppSastIsSastEngine() {
        assertTrue(AnalysisEngineCodes.isCppSast("cpp-sast"));
        assertTrue(AnalysisEngineCodes.isCppSast("C/C++内置引擎"));
        assertTrue(AnalysisEngineCodes.isSastEngine(AnalysisEngineCodes.CPP_SAST));
        assertEquals(AnalysisEngineCodes.CPP_SAST, AnalysisEngineCodes.normalize("C++ 内置引擎"));
    }

    private static Map<String, Object> sampleFacts() {
        Map<String, Object> traceStep = new LinkedHashMap<String, Object>();
        traceStep.put("kind", "source");
        traceStep.put("file", "main.c");
        traceStep.put("line", 6);
        traceStep.put("logicalId", "cpp:main.c#main");
        traceStep.put("expr", "getenv(\"QUERY_STRING\")");
        Map<String, Object> sinkStep = new LinkedHashMap<String, Object>();
        sinkStep.put("kind", "sink");
        sinkStep.put("file", "main.c");
        sinkStep.put("line", 9);
        sinkStep.put("logicalId", "cpp:main.c#main");
        sinkStep.put("expr", "system(cmd)");
        Map<String, Object> finding = new LinkedHashMap<String, Object>();
        finding.put("ruleCode", "cpp-command-injection");
        finding.put("type", "COMMAND_INJECTION");
        finding.put("severity", "critical");
        finding.put("file", "main.c");
        finding.put("line", 9);
        finding.put("verdict", "PROVEN");
        finding.put("confidence", 1.0);
        finding.put("methodName", "cpp:main.c#main");
        finding.put("message", "命令注入：system(cmd)");
        finding.put("fix", "使用 execv 族传参数列表");
        finding.put("sourceKind", "WEB_REQUEST");
        finding.put("trace", Arrays.asList(traceStep, sinkStep));
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("schemaVersion", "cpp-facts-v1");
        facts.put("findings", new ArrayList<Map<String, Object>>(Arrays.asList(finding)));
        facts.put("symbols", new ArrayList<>());
        facts.put("calls", new ArrayList<>());
        facts.put("parseErrors", new ArrayList<>());
        return facts;
    }

    @Test
    void factMapperMapsEnvelopeToUnifiedFinding() throws Exception {
        Map<String, Object> facts = sampleFacts();
        Map<String, Object> factsOut = com.codeaudit.code_audit_backend.analysis.cpp.CppFactMapper.extractFacts(facts);
        assertEquals("cpp-facts-v1", factsOut.get("schemaVersion"));
        AnalysisResult result = com.codeaudit.code_audit_backend.analysis.cpp.CppFactMapper.toResult("run-1", factsOut);
        assertEquals(AnalysisState.COMPLETED, result.getState());
        assertEquals("CPP_SAST", result.getEngine());
        assertEquals(1, result.getFindings().size());
        UnifiedFinding unified = result.getFindings().get(0);
        assertEquals("cpp-command-injection", unified.getRuleCode());
        assertEquals(FindingVerdict.PROVEN, unified.getProofStatus());
        assertEquals("main", unified.getMethodName());
        assertEquals("命令注入：system(cmd)", unified.getTitle());
        assertEquals("使用 execv 族传参数列表", unified.getRecommendation());
        assertNotNull(unified.getEvidence());
        assertEquals(2, unified.getEvidence().size());
        assertEquals("SOURCE", unified.getEvidence().get(0).getRole());
        assertEquals("SINK", unified.getEvidence().get(1).getRole());
        assertEquals("cpp:main.c#main", unified.getEvidence().get(0).getLogicalId());
    }

    @Test
    void sqlInjectionRequiresProvenForVulnerabilityRow() {
        UnifiedFinding proven = new UnifiedFinding();
        proven.setRuleCode("cpp-sql-injection");
        proven.setType("SQL_INJECTION");
        proven.setProofStatus(FindingVerdict.PROVEN);
        UnifiedFinding candidate = new UnifiedFinding();
        candidate.setRuleCode("cpp-sql-injection");
        candidate.setType("SQL_INJECTION");
        candidate.setProofStatus(FindingVerdict.CANDIDATE);
        assertTrue(com.codeaudit.code_audit_backend.analysis.cpp.CppFindingPersistenceService
                .persistVulnerabilityRow(proven));
        assertFalse(com.codeaudit.code_audit_backend.analysis.cpp.CppFindingPersistenceService
                .persistVulnerabilityRow(candidate));
    }
}
