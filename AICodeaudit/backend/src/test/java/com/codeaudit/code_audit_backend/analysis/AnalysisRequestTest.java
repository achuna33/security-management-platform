package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AnalysisRequestTest {

    @Test
    void excludesRuntimeOnlyScanObjectsFromJson() throws Exception {
        ScanOptions options = new ScanOptions();
        options.setScanDependencies(false);
        options.setScanComponentVulnerabilities(false);
        options.setUnzipFileBlacklist("");
        ScanExecutionContext ctx = ScanExecutionContext.builder()
                .taskId(1L)
                .projectId(2L)
                .revision("main")
                .engine(AnalysisEngineCodes.JAVA_DEEP)
                .scanOptions(options)
                .build();
        AnalysisRequest request = AnalysisRequest.fromScanContext(ctx, IncrementalScanPlan.fullScan("test"));

        String json = new ObjectMapper().writeValueAsString(request);

        assertFalse(json.contains("scanExecutionContext"));
        assertFalse(json.contains("incrementalScanPlan"));
        assertTrue(json.contains("\"scanDependencies\":false"));
        assertTrue(json.contains("\"scanComponentVulnerabilities\":false"));
    }

    @Test
    void derivesDependencyCodeAnalysisOnlyFromComponentScanSwitch() {
        ScanOptions options = new ScanOptions();
        options.setScanDependencies(true);
        options.setScanComponentVulnerabilities(false);
        options.setUnzipFileBlacklist("");
        ScanExecutionContext ctx = ScanExecutionContext.builder()
                .taskId(3L)
                .projectId(4L)
                .engine(AnalysisEngineCodes.JAVA_DEEP)
                .scanOptions(options)
                .build();

        AnalysisRequest request = AnalysisRequest.fromScanContext(ctx, IncrementalScanPlan.fullScan("test"));

        assertFalse((Boolean) request.getAnalyzerOptions().get("scanDependencies"));
        assertFalse((Boolean) request.getAnalyzerOptions().get("scanComponentVulnerabilities"));
    }

    @Test
    void forwardsGoWorkerTimeoutAndAnalysisOptions() {
        ScanExecutionContext ctx = ScanExecutionContext.builder()
                .taskId(5L)
                .projectId(6L)
                .engine(AnalysisEngineCodes.GO_DEEP)
                .language("go")
                .timeoutSeconds(900)
                .build();

        AnalysisRequest request = AnalysisRequest.fromScanContext(ctx, IncrementalScanPlan.fullScan("test"));

        assertEquals(900, request.getResourceLimits().get("timeoutSeconds"));
        assertEquals("go", request.getLanguage());
    }
}
