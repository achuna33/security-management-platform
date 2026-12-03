package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;
import com.codeaudit.code_audit_backend.component.ComponentScanResult;
import com.codeaudit.code_audit_backend.finding.FindingMergeResult;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.ScanScopeSnapshot;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import lombok.Value;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Value
public class ScanPipelineResult {

    private static final ObjectMapper SUMMARY_JSON = new ObjectMapper()
            .registerModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);

    int ruleGroupCount;
    int totalVulnerabilities;
    String resultSummaryJson;

    public static ScanPipelineResult fromEngineResult(Map<Long, List<Map<String, Object>>> result) throws JsonProcessingException {
        return fromCombined(result, null);
    }

    public static ScanPipelineResult fromCombined(
            Map<Long, List<Map<String, Object>>> result,
            ComponentScanResult componentScan) throws JsonProcessingException {
        return fromCombined(result, componentScan, null);
    }

    public static ScanPipelineResult fromCombined(
            Map<Long, List<Map<String, Object>>> result,
            ComponentScanResult componentScan,
            FindingMergeResult mergeResult) throws JsonProcessingException {
        return fromCombined(null, result, componentScan, mergeResult, null);
    }

    public static ScanPipelineResult fromCombined(
            ScanExecutionContext ctx,
            Map<Long, List<Map<String, Object>>> result,
            ComponentScanResult componentScan,
            FindingMergeResult mergeResult,
            IncrementalScanPlan incrementalPlan) throws JsonProcessingException {
        return fromCombined(ctx, result, componentScan, mergeResult, incrementalPlan, null);
    }

    public static ScanPipelineResult fromCombined(
            ScanExecutionContext ctx,
            Map<Long, List<Map<String, Object>>> result,
            ComponentScanResult componentScan,
            FindingMergeResult mergeResult,
            IncrementalScanPlan incrementalPlan,
            ScanResultSnapshot resultSnapshot) throws JsonProcessingException {
        return fromCombined(ctx, result, componentScan, mergeResult, incrementalPlan,
                resultSnapshot, null, null);
    }

    public static ScanPipelineResult fromCombined(
            ScanExecutionContext ctx,
            Map<Long, List<Map<String, Object>>> result,
            ComponentScanResult componentScan,
            FindingMergeResult mergeResult,
            IncrementalScanPlan incrementalPlan,
            ScanResultSnapshot resultSnapshot,
            AnalysisResult analysisResult,
            List<AnalysisWarning> pipelineWarnings) throws JsonProcessingException {
        int ruleGroups = result != null ? result.size() : 0;
        int totalVulns = 0;
        if (result != null) {
            for (List<Map<String, Object>> group : result.values()) {
                if (group != null) {
                    totalVulns += group.size();
                }
            }
        }
        Map<String, Object> summary = new HashMap<String, Object>();
        summary.put("ruleGroupCount", ruleGroups);
        summary.put("totalVulnerabilities", totalVulns);
        // 落库口径与引擎候选口径分开：totalVulnerabilities 是引擎原始候选（含被精度闸门
        // 判定为 SANITIZED/NOT_REACHABLE/INCONCLUSIVE、只落证据不落漏洞行的项）；
        // persistedVulnerabilities 是最终写入 vulnerabilities 的行数（台账关闭时省略）。
        if (mergeResult != null) {
            summary.put("persistedVulnerabilities", mergeResult.getSastCount());
            // 生命周期结论的可观测性：缺席推断是否执行、未执行的原因（可比性守卫）
            Map<String, Object> findingLifecycle = new HashMap<String, Object>();
            findingLifecycle.put("absenceInferenceApplied", mergeResult.isAbsenceInferenceApplied());
            findingLifecycle.put("guardReasons", mergeResult.getGuardReasons());
            findingLifecycle.put("created", mergeResult.getCreated());
            findingLifecycle.put("regressed", mergeResult.getRegressed());
            summary.put("findingLifecycle", findingLifecycle);
        }
        summary.put("totalFiles", 1);
        List<AnalysisWarning> combinedWarnings = new ArrayList<AnalysisWarning>();
        AnalysisCompleteness completeness = AnalysisCompleteness.COMPLETE;
        if (analysisResult != null) {
            if (analysisResult.getCompleteness() != null) {
                completeness = analysisResult.getCompleteness();
            }
            if (analysisResult.getWarnings() != null) {
                combinedWarnings.addAll(analysisResult.getWarnings());
            }
            Map<String, Object> analysis = new HashMap<String, Object>();
            analysis.put("analysisRunId", analysisResult.getAnalysisRunId());
            analysis.put("engine", analysisResult.getEngine());
            analysis.put("requestedEngine", analysisResult.getRequestedEngine());
            analysis.put("effectiveEngine", analysisResult.getEffectiveEngine());
            analysis.put("completeness", completeness.name());
            analysis.put("degradedReason", analysisResult.getDegradedReason());
            analysis.put("metrics", analysisResult.getMetrics());
            analysis.put("warnings", analysisResult.getWarnings());
            summary.put("analysis", analysis);
        }
        if (pipelineWarnings != null && !pipelineWarnings.isEmpty()) {
            combinedWarnings.addAll(pipelineWarnings);
            if (completeness == AnalysisCompleteness.COMPLETE) {
                completeness = AnalysisCompleteness.PARTIAL;
            }
        }
        summary.put("completeness", completeness.name());
        summary.put("warnings", combinedWarnings);
        if (componentScan != null) {
            Map<String, Object> cs = new HashMap<String, Object>();
            cs.put("enabled", true);
            cs.put("status", componentScan.getStatus());
            cs.put("totalComponents", componentScan.getTotalComponents());
            cs.put("vulnerableComponents", componentScan.getVulnerableComponents());
            cs.put("totalComponentVulns", componentScan.getTotalComponentVulns());
            cs.put("warnings", componentScan.getWarnings());
            cs.put("dataSource", componentScan.getDataSource());
            cs.put("byEcosystem", componentScan.getByEcosystem());
            if (componentScan.getIntelSnapshot() != null) {
                cs.put("intelSnapshot", componentScan.getIntelSnapshot());
            }
            summary.put("componentScan", cs);
        }
        if (mergeResult != null) {
            Map<String, Object> merge = new HashMap<String, Object>();
            merge.put("created", mergeResult.getCreated());
            merge.put("linked", mergeResult.getLinked());
            merge.put("regressed", mergeResult.getRegressed());
            merge.put("sastCount", mergeResult.getSastCount());
            merge.put("scaCount", mergeResult.getScaCount());
            summary.put("findingMerge", merge);
        }
        if (ctx != null) {
            summary.put("taskSnapshot", taskSnapshot(ctx));
            if (ctx.getScanScopeSnapshot() != null) {
                summary.put("scanScopeSnapshot", ctx.getScanScopeSnapshot().toSummaryMap());
            }
        }
        if (incrementalPlan != null) {
            summary.put("incrementalPlan", incrementalPlan.toSummaryMap());
        }
        if (resultSnapshot != null) {
            summary.put("finalSnapshot", resultSnapshot.toSummaryMap());
        }
        String json = ResultSummaryJson.sanitizeForStorage(SUMMARY_JSON.writeValueAsString(summary));
        return new ScanPipelineResult(ruleGroups, totalVulns, json);
    }

    private static Map<String, Object> taskSnapshot(ScanExecutionContext ctx) {
        Map<String, Object> snapshot = new HashMap<String, Object>();
        snapshot.put("taskId", ctx.getTaskId());
        snapshot.put("projectId", ctx.getProjectId());
        snapshot.put("revision", ctx.getRevision());
        snapshot.put("engine", ctx.getEngine());
        snapshot.put("artifactSha256", ctx.getArtifactSha256());
        snapshot.put("artifactSize", ctx.getArtifactSize());
        snapshot.put("fileUuid", ctx.getFileUuid());
        snapshot.put("triggerSource", ctx.getTriggerSource());
        snapshot.put("overwrite", ctx.isOverwrite());
        snapshot.put("skipCallGraph", ctx.isSkipCallGraph());
        if (ctx.getScanScopeSnapshot() != null) {
            snapshot.put("scopeFingerprint", ctx.getScanScopeSnapshot().getFingerprint());
        }
        return snapshot;
    }
}
