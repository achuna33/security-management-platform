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
    void aiMemEngineIsAvailableForEveryLanguage() {
        assertTrue(AnalysisEngineLanguageSupport.supports("AI技能引擎", "java源码"));
        assertTrue(AnalysisEngineLanguageSupport.supports("AI 技能引擎", "go"));
        assertTrue(AnalysisEngineLanguageSupport.supports("ai-mem", "php"));
        assertEquals(AnalysisEngineCodes.AI_MEM,
                AnalysisEngineLanguageSupport.resolveEngineForLanguage("AI技能引擎", "go"));
        assertEquals("AI 技能引擎", AnalysisEngineLanguageSupport.displayEngine("AI_MEM"));
    }
}
