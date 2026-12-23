package com.codeaudit.code_audit_backend.analysis.python;

import com.codeaudit.code_audit_backend.analysis.AnalysisCapabilities;
import com.codeaudit.code_audit_backend.analysis.AnalysisRunService;
import com.codeaudit.code_audit_backend.analysis.PythonStaticAnalysisEngine;
import com.codeaudit.code_audit_backend.analysis.worker.PythonAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.PythonWorkerProperties;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * 能力声明口径（GO-003）与 Go / PHP 引擎对齐：分析级别如实声明，未实现的能力显式写 false，
 * 不依赖 builder 对 primitive 的缺省值。
 */
class PythonStaticAnalysisEngineCapabilitiesTest {

    @Test
    void capabilitiesDeclareAstHeuristicAndExplicitlyDisclaimPrecision() {
        PythonStaticAnalysisEngine engine = engine();

        AnalysisCapabilities caps = engine.capabilities();

        assertTrue("AST_HEURISTIC".equals(caps.getAnalysisLevel()));
        assertTrue(caps.isSourceAnalysis());
        assertTrue(caps.getLanguages().contains("python"));
        // 过程间污点跟踪不等于指针 / 上下文 / 字段敏感
        assertFalse(caps.isPointsTo());
        assertFalse(caps.isContextSensitive());
        assertFalse(caps.isFieldSensitive());
        assertFalse(caps.isBytecodeAnalysis());
        assertFalse(caps.isFrameworkModels());
        assertFalse(caps.isLegacyNeo4jTaint());
    }

    @Test
    void precisionFlagsStayFalseEvenWhenTheWorkerIsAvailable() {
        PythonAnalysisWorkerClient workerClient = mock(PythonAnalysisWorkerClient.class);
        org.mockito.Mockito.when(workerClient.remoteAvailable()).thenReturn(true);
        PythonStaticAnalysisEngine engine = new PythonStaticAnalysisEngine(
                workerClient, mock(PythonWorkerProperties.class),
                mock(PythonFindingPersistenceService.class),
                mock(PythonCallGraphPersistenceService.class),
                mock(PythonGraphCandidateService.class),
                mock(AnalysisRunService.class));

        AnalysisCapabilities caps = engine.capabilities();

        // Worker 在场只放开「有调用图 / 路径敏感证据」，不改变分析级别与精度声明
        assertTrue(caps.isCallGraph());
        assertTrue(caps.isFlowSensitive());
        assertTrue("AST_HEURISTIC".equals(caps.getAnalysisLevel()));
        assertFalse(caps.isPointsTo());
        assertFalse(caps.isContextSensitive());
        assertFalse(caps.isFieldSensitive());
    }

    private static PythonStaticAnalysisEngine engine() {
        return new PythonStaticAnalysisEngine(
                mock(PythonAnalysisWorkerClient.class), mock(PythonWorkerProperties.class),
                mock(PythonFindingPersistenceService.class),
                mock(PythonCallGraphPersistenceService.class),
                mock(PythonGraphCandidateService.class),
                mock(AnalysisRunService.class));
    }
}
