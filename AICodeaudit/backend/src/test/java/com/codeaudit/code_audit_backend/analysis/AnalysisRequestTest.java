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
    void derivesDependencyCodeAnalysisFromAnalyzeSwitchOnly() {
        ScanOptions options = new ScanOptions();
        options.setScanDependencies(true);
        options.setScanComponentVulnerabilities(false);
        options.setAnalyzeDependencyCode(true);
        options.setUnzipFileBlacklist("");
        ScanExecutionContext ctx = ScanExecutionContext.builder()
                .taskId(3L)
                .projectId(4L)
                .engine(AnalysisEngineCodes.JAVA_DEEP)
                .scanOptions(options)
                .build();

        AnalysisRequest request = AnalysisRequest.fromScanContext(ctx, IncrementalScanPlan.fullScan("test"));

        // 派生值（worker 依赖代码入口）由 analyzeDependencyCode 单独决定：SCA 关也包含
        assertTrue((Boolean) request.getAnalyzerOptions().get("scanDependencies"));
        assertFalse((Boolean) request.getAnalyzerOptions().get("scanComponentVulnerabilities"));

        // 分析开关关：派生值 false（SCA 原始值不再合取）
        ScanOptions analyzeOff = new ScanOptions();
        analyzeOff.setScanComponentVulnerabilities(true);
        analyzeOff.setAnalyzeDependencyCode(false);
        analyzeOff.setUnzipFileBlacklist("");
        AnalysisRequest off = AnalysisRequest.fromScanContext(ScanExecutionContext.builder()
                        .taskId(3L).projectId(4L).engine(AnalysisEngineCodes.JAVA_DEEP)
                        .scanOptions(analyzeOff).build(),
                IncrementalScanPlan.fullScan("test"));
        assertFalse((Boolean) off.getAnalyzerOptions().get("scanDependencies"));
        assertTrue((Boolean) off.getAnalyzerOptions().get("scanComponentVulnerabilities"));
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
