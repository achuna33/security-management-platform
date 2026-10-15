package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import com.codeaudit.code_audit_backend.analysis.AnalysisMetrics;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;
import com.codeaudit.code_audit_backend.component.ComponentScanResult;
import com.codeaudit.code_audit_backend.finding.FindingMergeResult;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.scan.incremental.ScanScopeSnapshot;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanPipelineResultTest {

    @Test
    void fromCombined_serializesIntelSnapshotWithLocalDateTime() throws Exception {
        Map<String, Object> intelSnapshot = new LinkedHashMap<String, Object>();
        intelSnapshot.put("lastSuccessSyncAt", LocalDateTime.of(2026, 6, 1, 12, 30, 0));

        ComponentScanResult componentScan = ComponentScanResult.builder()
                .status(ComponentScanResult.STATUS_SUCCESS)
                .totalComponents(3)
                .vulnerableComponents(1)
                .totalComponentVulns(2)
                .dataSource("local")
                .warnings(Collections.emptyList())
                .byEcosystem(Collections.singletonMap("Maven", 3L))
                .intelSnapshot(intelSnapshot)
                .build();

        ScanPipelineResult result = assertDoesNotThrow(() ->
                ScanPipelineResult.fromCombined(Collections.emptyMap(), componentScan));

        assertTrue(result.getResultSummaryJson().contains("2026-06-01"));
    }

    @Test
    void fromCombined_includesScopeSnapshotAndIncrementalPlanMetadata() throws Exception {
        ScanOptions options = new ScanOptions();
        options.setScanDependencies(true);
        options.setScanComponentVulnerabilities(true);
        options.setAnalyzeDependencyCode(true);
        options.setRuleSetVersion("rules-v1");
        options.setAnalysisModelVersion("model-v1");
        options.setCallGraphSemanticVersion("graph-v1");
        options.setUnzipFileBlacklist("target/generated-sources");
        ScanScopeSnapshot snapshot = ScanScopeSnapshot.from("INTERNAL", options, 2);

        ScanExecutionContext ctx = ScanExecutionContext.builder()
                .taskId(99L)
                .projectId(42L)
                .revision("r1")
                .engine("INTERNAL")
                .scanScopeSnapshot(snapshot)
                .build();

        IncrementalScanPlan plan = IncrementalScanPlan.identicalReplay(10L, "reuse baseline");

        ScanPipelineResult result = assertDoesNotThrow(() ->
                ScanPipelineResult.fromCombined(ctx, Collections.emptyMap(), null, null, plan));

        assertTrue(result.getResultSummaryJson().contains("scanScopeSnapshot"));
        assertTrue(result.getResultSummaryJson().contains("incrementalPlan"));
        assertTrue(result.getResultSummaryJson().contains("reuse baseline"));
    }

    @Test
    void fromCombined_includesFinalSnapshotCounts() throws Exception {
        ScanResultSnapshot resultSnapshot = ScanResultSnapshot.builder()
                .taskId(99L)
                .projectId(42L)
                .effectiveMode("INCREMENTAL")
                .engineRuleGroupCount(3)
                .engineFindingCount(7)
                .storedSastCount(5)
                .storedComponentCount(2)
                .storedComponentVulnerabilityCount(4)
                .build();

        ScanPipelineResult result = assertDoesNotThrow(() ->
                ScanPipelineResult.fromCombined(null, Collections.emptyMap(), null, null, null, resultSnapshot));

        assertTrue(result.getResultSummaryJson().contains("finalSnapshot"));
        assertTrue(result.getResultSummaryJson().contains("\"storedTotalCount\":9"));
    }

    @Test
    void fromCombined_exposesFullFallbackReason() throws Exception {
        IncrementalScanPlan plan = IncrementalScanPlan.fullScan("无可用基线任务");
        ScanResultSnapshot snapshot = ScanResultSnapshot.builder()
                .effectiveMode("FULL")
                .reason("无可用基线任务")
                .build();
        ScanPipelineResult result = ScanPipelineResult.fromCombined(
                null, Collections.emptyMap(), null, null, plan, snapshot);

        assertTrue(result.getResultSummaryJson().contains("\"effectiveMode\":\"FULL\""));
        assertTrue(result.getResultSummaryJson().contains("\"fallbackReason\":\"无可用基线任务\""));
    }

    @Test
    void fromCombined_exposesPartialCompletenessAndWarnings() throws Exception {
        AnalysisWarning warning = AnalysisWarning.builder()
                .code("CALL_GRAPH_INCOMPLETE")
                .message("调用图存在失败文件")
                .stage("PARSE_CALLGRAPH")
                .count(1)
                .build();
        AnalysisResult analysisResult = AnalysisResult.builder()
                .analysisRunId("run-1")
                .engine("INTERNAL_FAST")
                .completeness(AnalysisCompleteness.PARTIAL)
                .metrics(AnalysisMetrics.builder()
                        .candidateFindingCount(3)
                        .persistedFindingCount(2)
                        .build())
                .warnings(Collections.singletonList(warning))
                .build();

        ScanPipelineResult result = ScanPipelineResult.fromCombined(
                null,
                Collections.emptyMap(),
                null,
                null,
                null,
                null,
                analysisResult,
                Collections.<AnalysisWarning>emptyList());

        assertTrue(result.getResultSummaryJson().contains("\"completeness\":\"PARTIAL\""));
        assertTrue(result.getResultSummaryJson().contains("CALL_GRAPH_INCOMPLETE"));
        assertTrue(result.getResultSummaryJson().contains("\"persistedFindingCount\":2"));
    }

    @Test
    void fromCombined_omitsEngineResultAndKeepsBoundedJson() throws Exception {
        Map<Long, List<Map<String, Object>>> huge = new HashMap<Long, List<Map<String, Object>>>();
        List<Map<String, Object>> findings = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < 4000; i++) {
            Map<String, Object> finding = new LinkedHashMap<String, Object>();
            finding.put("id", i);
            finding.put("message", "finding-payload-" + i);
            findings.add(finding);
        }
        huge.put(7L, findings);

        ScanPipelineResult result = ScanPipelineResult.fromCombined(huge, null);
        String json = result.getResultSummaryJson();

        assertFalse(json.contains("engineResult"));
        assertFalse(json.contains("finding-payload-"));
        assertTrue(json.length() < 8_192);
        assertEquals(4000, result.getTotalVulnerabilities());
        assertEquals(1, result.getRuleGroupCount());
        assertTrue(json.contains("\"totalVulnerabilities\":4000"));
    }

    @Test
    void fromCombined_carriesBothCandidateAndPersistedCounts() throws Exception {
        // 引擎候选 65 条，精度闸门后落库 22 条：两个口径都要出现在 summary 里
        Map<Long, List<Map<String, Object>>> result = new HashMap<Long, List<Map<String, Object>>>();
        List<Map<String, Object>> findings = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < 65; i++) {
            findings.add(new LinkedHashMap<String, Object>());
        }
        result.put(1L, findings);
        FindingMergeResult mergeResult = FindingMergeResult.builder()
                .sastCount(22)
                .scaCount(0)
                .build();

        ScanPipelineResult pipelineResult = ScanPipelineResult.fromCombined(
                null, result, null, mergeResult, null, null);
        String json = pipelineResult.getResultSummaryJson();

        assertTrue(json.contains("\"totalVulnerabilities\":65"));
        assertTrue(json.contains("\"persistedVulnerabilities\":22"));
    }

    @Test
    void fromCombined_omitsPersistedCountWhenMergeResultAbsent() throws Exception {
        // 台账关闭（mergeResult=null）时不写 persistedVulnerabilities，前端回退旧口径
        Map<Long, List<Map<String, Object>>> result = new HashMap<Long, List<Map<String, Object>>>();
        result.put(1L, Collections.singletonList(new LinkedHashMap<String, Object>()));

        ScanPipelineResult pipelineResult = ScanPipelineResult.fromCombined(result, null);
        String json = pipelineResult.getResultSummaryJson();

        assertTrue(json.contains("\"totalVulnerabilities\":1"));
        assertFalse(json.contains("persistedVulnerabilities"));
    }
}
