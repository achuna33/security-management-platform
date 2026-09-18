package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.audit.codeql.CodeQlEngine;
import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.codeaudit.code_audit_backend.scan.ScanCancelledException;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CodeQlStaticAnalysisEngineTest {

    @Mock
    private CodeQlEngine codeQlEngine;
    @Mock
    private AnalysisRunService analysisRunService;

    @InjectMocks
    private CodeQlStaticAnalysisEngine engine;

    private AnalysisRequest request() {
        ScanExecutionContext context = ScanExecutionContext.builder()
                .taskId(42L)
                .projectId(7L)
                .revision("main")
                .engine(AnalysisEngineCodes.CODEQL)
                .language("java")
                .build();
        return AnalysisRequest.fromScanContext(context, null);
    }

    @Test
    void capabilitiesClaimCancellationNowThatRegistryInterrupts() {
        assertTrue(engine.capabilities().isCancellation());
    }

    @Test
    void submitStoresResultAndCollectReturnsItWithoutRunServiceFallback() throws Exception {
        when(codeQlEngine.executeForTask(any(ScanExecutionContext.class)))
                .thenReturn(Collections.<Long, List<Map<String, Object>>>emptyMap());
        AnalysisRequest request = request();

        AnalysisHandle handle = engine.submit(request);

        assertEquals(AnalysisState.COMPLETED, handle.getState());
        AnalysisResult result = engine.collect(request.getAnalysisRunId());
        assertEquals(AnalysisEngineCodes.CODEQL, result.getEngine());
        assertNotNull(result.getMetrics());
        verify(analysisRunService).complete(any(AnalysisResult.class));
        verify(analysisRunService, never()).find(anyString());
    }

    @Test
    void cancelBeforeSubmitMarksRunCancelledWithoutExecutingEngine() throws Exception {
        AnalysisRequest request = request();
        engine.cancel(request.getAnalysisRunId());

        assertThrows(ScanCancelledException.class, new org.junit.jupiter.api.function.Executable() {
            @Override
            public void execute() throws Throwable {
                engine.submit(request);
            }
        });
        verify(codeQlEngine, never()).executeForTask(any(ScanExecutionContext.class));
        verify(analysisRunService).cancel(eq(request), eq(AnalysisEngineCodes.CODEQL), anyString());
        verify(analysisRunService, never()).complete(any(AnalysisResult.class));
    }

    @Test
    void collectFallsBackToAnalysisRunFactSourceAfterCacheEviction() {
        AnalysisRequest request = request();
        AnalysisRun run = new AnalysisRun();
        AnalysisResult persisted = AnalysisResult.completed(
                request.getAnalysisRunId(),
                AnalysisEngineCodes.CODEQL,
                request.getProfile(),
                Collections.<Long, List<Map<String, Object>>>emptyMap(),
                100L);
        when(analysisRunService.find(request.getAnalysisRunId())).thenReturn(Optional.of(run));
        when(analysisRunService.toResult(run)).thenReturn(persisted);

        AnalysisResult result = engine.collect(request.getAnalysisRunId());

        assertEquals(AnalysisEngineCodes.CODEQL, result.getEngine());
        verify(analysisRunService).find(request.getAnalysisRunId());
    }
}
