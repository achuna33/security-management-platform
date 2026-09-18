package com.codeaudit.code_audit_backend.analysis;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AnalysisEngineCodesTest {

    @Test
    void normalizesLegacyEngineAliases() {
        assertEquals(AnalysisEngineCodes.INTERNAL, AnalysisEngineCodes.normalize(null));
        assertEquals(AnalysisEngineCodes.INTERNAL, AnalysisEngineCodes.normalize("builtin"));
        assertEquals(AnalysisEngineCodes.INTERNAL, AnalysisEngineCodes.normalize("内置引擎"));
        assertEquals(AnalysisEngineCodes.INTERNAL_FAST, AnalysisEngineCodes.normalize("internal-fast"));
        assertEquals(AnalysisEngineCodes.CODEQL, AnalysisEngineCodes.normalize("codeql"));
        assertEquals(AnalysisEngineCodes.JAVA_DEEP, AnalysisEngineCodes.normalize("java-deep"));
        assertEquals(AnalysisEngineCodes.JAVA_DEEP, AnalysisEngineCodes.normalize("Java 高精度引擎"));
        assertEquals(AnalysisEngineCodes.JAVA_DEEP, AnalysisEngineCodes.normalize("Java 深度引擎"));
        assertEquals(AnalysisEngineCodes.GO_DEEP, AnalysisEngineCodes.normalize("Go 高精度引擎"));
        assertEquals(AnalysisEngineCodes.GO_DEEP, AnalysisEngineCodes.normalize("Go AST 引擎"));
        assertEquals(AnalysisEngineCodes.PHP_SAST, AnalysisEngineCodes.normalize("php-sast"));
        assertEquals(AnalysisEngineCodes.PHP_SAST, AnalysisEngineCodes.normalize("PHP 商业级引擎"));
        assertEquals(AnalysisEngineCodes.NODE_SAST, AnalysisEngineCodes.normalize("node-sast"));
        assertEquals(AnalysisEngineCodes.NODE_SAST, AnalysisEngineCodes.normalize("js-sast"));
        assertEquals(AnalysisEngineCodes.NODE_SAST, AnalysisEngineCodes.normalize("Node 内置引擎"));
        assertEquals(AnalysisEngineCodes.AI_MEM, AnalysisEngineCodes.normalize("AI技能引擎"));
        assertEquals(AnalysisEngineCodes.AI_MEM, AnalysisEngineCodes.normalize("ai-mem"));
    }

    @Test
    void recognizesInternalFastCompatibilityCodes() {
        assertTrue(AnalysisEngineCodes.isInternalFast("INTERNAL"));
        assertTrue(AnalysisEngineCodes.isInternalFast("INTERNAL_FAST"));
        assertTrue(AnalysisEngineCodes.isInternalFast("builtin"));
    }

    @Test
    void recognizesPhpSastCodes() {
        assertTrue(AnalysisEngineCodes.isPhpSast("PHP_SAST"));
        assertTrue(AnalysisEngineCodes.isPhpSast("php内置引擎"));
    }

    @Test
    void recognizesNodeSastCodes() {
        assertTrue(AnalysisEngineCodes.isNodeSast("NODE_SAST"));
        assertTrue(AnalysisEngineCodes.isNodeSast("js-sast"));
        assertTrue(AnalysisEngineCodes.isNodeSast("Node内置引擎"));
        assertEquals("NODEJS", AnalysisEngineCodes.normalize("nodejs"));
    }

    @Test
    void recognizesAiMemCodes() {
        assertTrue(AnalysisEngineCodes.isAiMem("AI_MEM"));
        assertTrue(AnalysisEngineCodes.isAiMem("AI 技能引擎"));
    }
}
