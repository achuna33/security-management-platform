package com.codeaudit.code_audit_backend.analysis;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * isSastEngine 白名单锁定：SAST 规则引擎（含外部 SARIF）为 true，
 * 其余（AI_MEM 与未来 AI 检测通道）为 false——新增 AI 引擎不允许被静默归入 SAST。
 */
class AnalysisEngineCodesTest {

    @Test
    void ownSastEnginesBelongToWhitelist() {
        assertTrue(AnalysisEngineCodes.isSastEngine(AnalysisEngineCodes.INTERNAL));
        assertTrue(AnalysisEngineCodes.isSastEngine(AnalysisEngineCodes.INTERNAL_FAST));
        assertTrue(AnalysisEngineCodes.isSastEngine(AnalysisEngineCodes.CODEQL));
        assertTrue(AnalysisEngineCodes.isSastEngine(AnalysisEngineCodes.JAVA_DEEP));
        assertTrue(AnalysisEngineCodes.isSastEngine(AnalysisEngineCodes.GO_DEEP));
        assertTrue(AnalysisEngineCodes.isSastEngine(AnalysisEngineCodes.PHP_SAST));
        assertTrue(AnalysisEngineCodes.isSastEngine(AnalysisEngineCodes.NODE_SAST));
        assertTrue(AnalysisEngineCodes.isSastEngine(AnalysisEngineCodes.CSHARP_SAST));
        assertTrue(AnalysisEngineCodes.isSastEngine(AnalysisEngineCodes.PYTHON_SAST));
    }

    @Test
    void externalSarifCountsAsRuleScan() {
        assertTrue(AnalysisEngineCodes.isSastEngine(AnalysisEngineCodes.EXTERNAL_SARIF));
    }

    @Test
    void blankEngineDefaultsToInternalSast() {
        assertTrue(AnalysisEngineCodes.isSastEngine(null));
        assertTrue(AnalysisEngineCodes.isSastEngine(""));
        assertTrue(AnalysisEngineCodes.isSastEngine("   "));
    }

    @Test
    void sastAliasesNormalizeIntoWhitelist() {
        assertTrue(AnalysisEngineCodes.isSastEngine("internal"));
        assertTrue(AnalysisEngineCodes.isSastEngine("builtin"));
        assertTrue(AnalysisEngineCodes.isSastEngine("java深度引擎"));
        assertTrue(AnalysisEngineCodes.isSastEngine("php"));
        assertTrue(AnalysisEngineCodes.isSastEngine("node-sast"));
        assertTrue(AnalysisEngineCodes.isSastEngine("csharp_sast"));
        assertTrue(AnalysisEngineCodes.isSastEngine("python-sast"));
        assertTrue(AnalysisEngineCodes.isSastEngine("python"));
        assertTrue(AnalysisEngineCodes.isSastEngine("Python 内置引擎"));
        assertTrue(AnalysisEngineCodes.isSastEngine("codeql"));
    }

    @Test
    void aiChannelsFallOutsideWhitelist() {
        assertFalse(AnalysisEngineCodes.isSastEngine(AnalysisEngineCodes.AI_MEM));
        assertFalse(AnalysisEngineCodes.isSastEngine("ai-mem"));
        assertFalse(AnalysisEngineCodes.isSastEngine("ai审计引擎"));
    }

    @Test
    void unknownFutureAiEnginesAreNotSilentlySast() {
        // 未来新增 AI 检测通道（未登记进白名单）必须走 AI 侧，而不是被误标为 SAST
        assertFalse(AnalysisEngineCodes.isSastEngine("AI_RAG"));
        assertFalse(AnalysisEngineCodes.isSastEngine("AI_AGENT_V2"));
    }
}
