package com.codeaudit.code_audit_backend.analysis.aimem;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

final class AiMemFindingParser {

    private AiMemFindingParser() {
    }

    static List<UnifiedFinding> parse(String raw, int maxFindings) {
        JSONArray array = extractArray(raw);
        if (array == null || array.isEmpty()) {
            return Collections.emptyList();
        }
        List<UnifiedFinding> findings = new ArrayList<UnifiedFinding>();
        int limit = Math.max(1, maxFindings);
        for (int i = 0; i < array.size() && findings.size() < limit; i++) {
            JSONObject item = array.getJSONObject(i);
            if (item == null) {
                continue;
            }
            UnifiedFinding finding = toFinding(item);
            if (finding != null) {
                findings.add(finding);
            }
        }
        return findings;
    }

    private static UnifiedFinding toFinding(JSONObject item) {
        String title = firstText(item, "title", "name", "ruleCode");
        String description = firstText(item, "description", "detail", "evidence");
        if (!StringUtils.hasText(title) && !StringUtils.hasText(description)) {
            return null;
        }
        String type = normalizeType(firstText(item, "type", "category", "ruleCode"));
        String file = firstText(item, "file", "path", "filename");
        Integer line = firstInt(item, "line", "startLine", "lineNumber");
        UnifiedFinding finding = UnifiedFinding.builder()
                .title(StringUtils.hasText(title) ? title : type)
                .description(description)
                .recommendation(firstText(item, "recommendation", "fix", "remediation"))
                .type(type)
                .severity(normalizeSeverity(firstText(item, "severity", "level")))
                .file(file)
                .line(line)
                .methodName(firstText(item, "methodName", "method", "function"))
                .ruleCode(defaultText(firstText(item, "ruleCode", "ruleId", "id"), type))
                .rulePattern(firstText(item, "rulePattern", "sink", "entry"))
                .proofStatus(FindingVerdict.resolve(firstText(item, "proofStatus", "verdict", "evidence_status"), null))
                .confidenceScore(firstDouble(item, "confidence", "confidenceScore"))
                .build();
        String evidence = firstText(item, "evidence", "rationale");
        if (StringUtils.hasText(evidence)) {
            finding.setEvidence(Collections.singletonList(EvidenceStep.builder()
                    .sequence(1)
                    .kind("ai-mem-playbook")
                    .role("analysis")
                    .file(file)
                    .line(line)
                    .methodName(finding.getMethodName())
                    .description(evidence)
                    .build()));
        }
        if (finding.getConfidenceScore() == null) {
            finding.setConfidenceScore(0.55D);
        }
        if (finding.getProofStatus() == FindingVerdict.PROVEN && finding.getConfidenceScore() < 0.8D) {
            finding.setProofStatus(FindingVerdict.CANDIDATE);
        }
        return finding;
    }

    static JSONArray extractArray(String raw) {
        if (!StringUtils.hasText(raw)) {
            return null;
        }
        String text = stripFence(raw.trim());
        try {
            Object parsed = JSON.parse(text);
            return asFindingArray(parsed);
        } catch (Exception ignored) {
            int start = text.indexOf('{');
            int end = text.lastIndexOf('}');
            if (start >= 0 && end > start) {
                try {
                    return asFindingArray(JSON.parse(text.substring(start, end + 1)));
                } catch (Exception ignoredAgain) {
                    return null;
                }
            }
            return null;
        }
    }

    private static JSONArray asFindingArray(Object parsed) {
        if (parsed instanceof JSONArray) {
            return (JSONArray) parsed;
        }
        if (parsed instanceof JSONObject) {
            JSONObject object = (JSONObject) parsed;
            JSONArray findings = object.getJSONArray("findings");
            if (findings != null) {
                return findings;
            }
            JSONArray results = object.getJSONArray("results");
            if (results != null) {
                return results;
            }
        }
        return null;
    }

    private static String stripFence(String text) {
        String trimmed = text.trim();
        if (trimmed.startsWith("```")) {
            int newline = trimmed.indexOf('\n');
            int end = trimmed.lastIndexOf("```");
            if (newline > 0 && end > newline) {
                return trimmed.substring(newline + 1, end).trim();
            }
        }
        return trimmed;
    }

    private static String normalizeType(String raw) {
        if (!StringUtils.hasText(raw)) {
            return "ACCESS_CONTROL";
        }
        String value = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_').replace(' ', '_');
        if (value.contains("IDOR") || value.contains("OBJECT_SCOPE") || value.contains("HORIZONTAL")) {
            return "IDOR";
        }
        if (value.contains("AUTH") || value.contains("PRIVILEGE") || value.contains("越权")
                || value.contains("权限") || value.contains("ACCESS")) {
            return "ACCESS_CONTROL";
        }
        if (value.contains("SQL")) {
            return "SQL_INJECTION";
        }
        if (value.contains("COMMAND") || value.contains("RCE")) {
            return "COMMAND_INJECTION";
        }
        if (value.contains("SSRF")) {
            return "SSRF";
        }
        if (value.contains("XSS")) {
            return "XSS";
        }
        if (value.contains("PATH") || value.contains("TRAVERSAL") || value.contains("FILE_READ")) {
            return "PATH_TRAVERSAL";
        }
        return value.length() > 64 ? "ACCESS_CONTROL" : value;
    }

    private static String normalizeSeverity(String raw) {
        if (!StringUtils.hasText(raw)) {
            return "MEDIUM";
        }
        String value = raw.trim().toUpperCase(Locale.ROOT);
        if ("CRITICAL".equals(value) || "HIGH".equals(value) || "MEDIUM".equals(value) || "LOW".equals(value)
                || "INFO".equals(value)) {
            return value;
        }
        if (value.contains("严重") || value.contains("高")) {
            return "HIGH";
        }
        if (value.contains("低")) {
            return "LOW";
        }
        return "MEDIUM";
    }

    private static String firstText(JSONObject item, String... keys) {
        for (String key : keys) {
            String value = item.getString(key);
            if (StringUtils.hasText(value)) {
                return value.trim();
            }
        }
        return "";
    }

    private static Integer firstInt(JSONObject item, String... keys) {
        for (String key : keys) {
            Integer value = item.getInteger(key);
            if (value != null && value.intValue() > 0) {
                return value;
            }
        }
        return null;
    }

    private static Double firstDouble(JSONObject item, String... keys) {
        for (String key : keys) {
            Double value = item.getDouble(key);
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
