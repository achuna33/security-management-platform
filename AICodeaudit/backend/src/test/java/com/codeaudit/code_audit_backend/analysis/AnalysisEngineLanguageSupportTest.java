package com.codeaudit.code_audit_backend.analysis;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AnalysisEngineLanguageSupportTest {

    @Test
    void defaultEngineForGoIsGoDeep() {
        assertEquals(AnalysisEngineCodes.GO_DEEP, AnalysisEngineLanguageSupport.defaultEngineForLanguage("go"));
        assertEquals(AnalysisEngineCodes.GO_DEEP, AnalysisEngineLanguageSupport.defaultEngineForLanguage("golang"));
    }

    @Test
    void goSupportsGoDeepAndCodeQlFallback() {
        assertTrue(AnalysisEngineLanguageSupport.supports("Go 高精度引擎", "go"));
        assertTrue(AnalysisEngineLanguageSupport.supports("Go AST 引擎", "go"));
        assertEquals("Go AST 引擎", AnalysisEngineLanguageSupport.displayEngine("GO_DEEP"));
        assertEquals("Java 深度引擎", AnalysisEngineLanguageSupport.displayEngine("JAVA_DEEP"));
        assertTrue(AnalysisEngineLanguageSupport.supports("CodeQL", "go"));
        assertFalse(AnalysisEngineLanguageSupport.supports("内置引擎", "go"));
        assertFalse(AnalysisEngineLanguageSupport.supports("Java 高精度引擎", "go"));
    }

    @Test
    void resolveEngineRejectsUnsupportedGoEngine() {
        IllegalArgumentException error = assertThrows(
                IllegalArgumentException.class,
                () -> AnalysisEngineLanguageSupport.resolveEngineForLanguage("内置引擎", "go"));

        assertTrue(error.getMessage().contains("Go"));
        assertTrue(error.getMessage().contains("默认引擎"));
    }

    @Test
    void javaFamilyKeepsExistingEngineChoices() {
        assertEquals(AnalysisEngineCodes.INTERNAL,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("内置引擎", "java源码"));
        assertEquals(AnalysisEngineCodes.JAVA_DEEP,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("Java 高精度引擎", "java字节码"));
        assertEquals(AnalysisEngineCodes.CODEQL,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("CodeQL", "java"));
    }

    @Test
    void phpDefaultsToPhpSast() {
        assertEquals(AnalysisEngineCodes.PHP_SAST, AnalysisEngineLanguageSupport.defaultEngineForLanguage("php"));
        assertEquals(AnalysisEngineCodes.PHP_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage(null, "PHP语言"));
        assertEquals(AnalysisEngineCodes.PHP_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("内置引擎", "php源码"));
        assertTrue(LanguageCodes.isPhp("php源码"));
    }

    @Test
    void phpInternalAliasRoutesToPhpSastForCompatibility() {
        assertEquals(AnalysisEngineCodes.PHP_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("内置引擎", "php"));
        assertEquals(AnalysisEngineCodes.PHP_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("internal-fast", "php"));
    }

    @Test
    void phpRejectsCodeQlAndJavaDeep() {
        assertTrue(AnalysisEngineLanguageSupport.supports("php-sast", "php"));
        assertFalse(AnalysisEngineLanguageSupport.supports("CodeQL", "php"));
        assertFalse(AnalysisEngineLanguageSupport.supports("Java 高精度引擎", "php"));
    }

    @Test
    void javascriptDefaultsToNodeSast() {
        assertEquals(AnalysisEngineCodes.NODE_SAST,
                AnalysisEngineLanguageSupport.defaultEngineForLanguage("javascript"));
        assertEquals(AnalysisEngineCodes.NODE_SAST,
                AnalysisEngineLanguageSupport.defaultEngineForLanguage("typescript"));
        assertEquals(AnalysisEngineCodes.NODE_SAST,
                AnalysisEngineLanguageSupport.defaultEngineForLanguage("node.js"));
        assertEquals(AnalysisEngineCodes.NODE_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage(null, "js"));
    }

    @Test
    void javascriptInternalAliasRoutesToNodeSast() {
        assertEquals(AnalysisEngineCodes.NODE_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("内置引擎", "javascript"));
        assertEquals(AnalysisEngineCodes.NODE_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("internal-fast", "ts"));
        assertEquals("Node 内置引擎", AnalysisEngineLanguageSupport.displayEngine("NODE_SAST"));
    }

    @Test
    void javascriptRejectsInternalAndCodeQl() {
        assertTrue(AnalysisEngineLanguageSupport.supports("node-sast", "javascript"));
        assertFalse(AnalysisEngineLanguageSupport.supports("CodeQL", "javascript"));
        assertFalse(AnalysisEngineLanguageSupport.supports("内置引擎", "javascript"));
        assertFalse(AnalysisEngineLanguageSupport.supports("Java 高精度引擎", "javascript"));
        assertTrue(AnalysisEngineLanguageSupport.supports("AI技能引擎", "javascript"));
    }

    @Test
    void csharpDefaultsToCsharpSastIncludingUnsetEngine() {
        assertEquals(AnalysisEngineCodes.CSHARP_SAST,
                AnalysisEngineLanguageSupport.defaultEngineForLanguage("csharp"));
        assertEquals(AnalysisEngineCodes.CSHARP_SAST,
                AnalysisEngineLanguageSupport.defaultEngineForLanguage("cs"));
        assertEquals(AnalysisEngineCodes.CSHARP_SAST,
                AnalysisEngineLanguageSupport.defaultEngineForLanguage("c#"));
        assertEquals(AnalysisEngineCodes.CSHARP_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage(null, "csharp"));
        assertFalse(AnalysisEngineCodes.INTERNAL.equals(
                AnalysisEngineLanguageSupport.defaultEngineForLanguage("csharp")));
    }

    @Test
    void csharpInternalAliasRoutesToCsharpSast() {
        assertEquals(AnalysisEngineCodes.CSHARP_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("内置引擎", "csharp"));
        assertEquals(AnalysisEngineCodes.CSHARP_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("INTERNAL", "csharp"));
        assertEquals(AnalysisEngineCodes.CSHARP_SAST,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("internal-fast", "c#"));
        assertEquals("C# 内置引擎", AnalysisEngineLanguageSupport.displayEngine("CSHARP_SAST"));
    }

    @Test
    void csharpRejectsJavaDeepInternalAndCodeQlButAllowsAiMem() {
        assertTrue(AnalysisEngineLanguageSupport.supports("csharp-sast", "csharp"));
        assertFalse(AnalysisEngineLanguageSupport.supports("CodeQL", "csharp"));
        assertFalse(AnalysisEngineLanguageSupport.supports("内置引擎", "csharp"));
        assertFalse(AnalysisEngineLanguageSupport.supports("Java 高精度引擎", "csharp"));
        assertTrue(AnalysisEngineLanguageSupport.supports("AI技能引擎", "csharp"));
    }

    @Test
    void aiMemEngineIsAvailableForEveryLanguage() {
        assertTrue(AnalysisEngineLanguageSupport.supports("AI技能引擎", "java源码"));
        assertTrue(AnalysisEngineLanguageSupport.supports("AI 技能引擎", "go"));
        assertTrue(AnalysisEngineLanguageSupport.supports("ai-mem", "php"));
        assertEquals(AnalysisEngineCodes.AI_MEM,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("AI技能引擎", "go"));
        assertEquals("AI 技能引擎", AnalysisEngineLanguageSupport.displayEngine("AI_MEM"));
    }
}
