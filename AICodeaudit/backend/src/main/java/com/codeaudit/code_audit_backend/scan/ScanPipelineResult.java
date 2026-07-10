package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.component.ComponentScanResult;
import com.codeaudit.code_audit_backend.finding.FindingMergeResult;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import lombok.Value;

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
        summary.put("totalFiles", 1);
        if (result != null) {
            summary.put("engineResult", result);
        }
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
        String json = SUMMARY_JSON.writeValueAsString(summary);
        return new ScanPipelineResult(ruleGroups, totalVulns, json);
    }
}
