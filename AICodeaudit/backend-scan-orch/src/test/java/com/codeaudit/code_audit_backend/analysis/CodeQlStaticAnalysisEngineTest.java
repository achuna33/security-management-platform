package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.audit.codeql.CodeQlEngine;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class CodeQlStaticAnalysisEngineTest {

    @Test
    void submitRejectsUnsupportedLanguage() {
        CodeQlStaticAnalysisEngine engine = new CodeQlStaticAnalysisEngine(
                mock(CodeQlEngine.class), mock(AnalysisRunService.class),
                ScanStageExecutorService.direct());
        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("codeql-php")
                .language("php")
                .engine(AnalysisEngineCodes.CODEQL)
                .scanExecutionContext(ScanExecutionContext.builder()
                        .projectId(1L)
                        .taskId(2L)
                        .engine(AnalysisEngineCodes.CODEQL)
                        .language("php")
                        .artifactPath("/tmp/src")
                        .build())
                .build();
        IllegalArgumentException error = org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class, () -> engine.submit(request));
        assertTrue(error.getMessage().contains("CODEQL_CONFIG_INVALID"));
        assertTrue(error.getMessage().contains("php"));
    }

    @Test
    void capabilitiesStayHonestForUnsupportedLanguagesAndCallGraph() {
        CodeQlStaticAnalysisEngine engine = new CodeQlStaticAnalysisEngine(
                mock(CodeQlEngine.class), mock(AnalysisRunService.class),
                ScanStageExecutorService.direct());
        AnalysisCapabilities caps = engine.capabilities();
        assertTrue(caps.getLanguages().contains("java"));
        assertTrue(caps.getLanguages().contains("go"));
        assertEquals(2, caps.getLanguages().size());
        assertFalse(caps.isCallGraph());
        assertFalse(caps.isFrameworkModels());
        assertFalse(caps.isPointsTo());
        assertFalse(caps.isIncremental());
        assertTrue(caps.isRequiresSastPermit());
    }

    @Test
    void submitReturnsRunningThenCollectWaitsForCompletion() throws Exception {
        CodeQlEngine codeQlEngine = mock(CodeQlEngine.class);
        final CountDownLatch started = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        when(codeQlEngine.executeForTask(any(ScanExecutionContext.class))).thenAnswer(invocation -> {
            started.countDown();
            assertTrue(release.await(5, TimeUnit.SECONDS));
            return Collections.emptyMap();
        });
        ScanStageExecutorService executor = new ScanStageExecutorService(
                true, 1, 4, 1, 4, 1, 4, 1, 4, 1, 4);
        try {
            CodeQlStaticAnalysisEngine engine = new CodeQlStaticAnalysisEngine(
                    codeQlEngine, mock(AnalysisRunService.class), executor);
            AnalysisRequest request = request("codeql-async-1", 1L);
            AnalysisHandle handle = engine.submit(request);
            assertEquals(AnalysisState.RUNNING, handle.getState());
            assertTrue(started.await(5, TimeUnit.SECONDS));
            assertEquals(AnalysisState.RUNNING, engine.query("codeql-async-1").getState());
            release.countDown();
            AnalysisResult result = engine.collect("codeql-async-1");
            assertEquals(AnalysisState.COMPLETED, result.getState());
            assertEquals(AnalysisState.COMPLETED, engine.query("codeql-async-1").getState());
        } finally {
            release.countDown();
            executor.shutdown();
        }
    }

    @Test
    void sameProjectSecondCodeQlRunFailsFast() throws Exception {
        CodeQlEngine codeQlEngine = mock(CodeQlEngine.class);
        final CountDownLatch started = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        when(codeQlEngine.executeForTask(any(ScanExecutionContext.class))).thenAnswer(invocation -> {
            started.countDown();
            assertTrue(release.await(5, TimeUnit.SECONDS));
            return Collections.emptyMap();
        });
        ScanStageExecutorService executor = new ScanStageExecutorService(
                true, 1, 8, 2, 8, 1, 4, 1, 4, 1, 4);
        try {
            CodeQlStaticAnalysisEngine engine = new CodeQlStaticAnalysisEngine(
                    codeQlEngine, mock(AnalysisRunService.class), executor);
            AnalysisHandle first = engine.submit(request("codeql-p-1", 9L));
            assertEquals(AnalysisState.RUNNING, first.getState());
            assertTrue(started.await(5, TimeUnit.SECONDS));
            AnalysisHandle second = engine.submit(request("codeql-p-2", 9L));
            assertEquals(AnalysisState.RUNNING, second.getState());
            AnalysisResult busy = engine.collect("codeql-p-2");
            assertEquals(AnalysisState.FAILED, busy.getState());
            assertTrue(busy.getDegradedReason() != null && busy.getDegradedReason().contains("已有 CodeQL"));
            release.countDown();
            AnalysisResult done = engine.collect("codeql-p-1");
            assertEquals(AnalysisState.COMPLETED, done.getState());
        } finally {
            release.countDown();
            executor.shutdown();
        }
    }

    private static AnalysisRequest request(String runId, long projectId) {
        return AnalysisRequest.builder()
                .analysisRunId(runId)
                .projectId(projectId)
                .engine(AnalysisEngineCodes.CODEQL)
                .scanExecutionContext(ScanExecutionContext.builder()
                        .projectId(projectId)
                        .taskId(2L)
                        .engine(AnalysisEngineCodes.CODEQL)
                        .artifactPath("/tmp/src")
                        .build())
                .build();
    }
}
