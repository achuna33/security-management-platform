package com.codeaudit.javaanalysisworker.cli;

import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CLI 扫描报告输出：完整 JSON（与 worker-v1 契约同构）与人读 Markdown 摘要。
 */
final class CliReportWriter {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final List<String> SEVERITY_ORDER = Arrays.asList(
            "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO");

    private CliReportWriter() {
    }

    static void writeJson(AnalysisResult result, Path target) throws IOException {
        Files.createDirectories(target.toAbsolutePath().getParent());
        try (Writer writer = Files.newBufferedWriter(target, StandardCharsets.UTF_8)) {
            MAPPER.writerWithDefaultPrettyPrinter().writeValue(writer, result);
        }
    }

    static void writeMarkdown(AnalysisResult result, Path target, String sourceLabel) throws IOException {
        List<Object> findings = result.getFindings() == null
                ? new ArrayList<Object>()
                : new ArrayList<Object>(result.getFindings());
        sortFindingsBySeverity(findings);

        StringBuilder sb = new StringBuilder();
        sb.append("# AICodeaudit Java 扫描报告\n\n");
        sb.append("- 扫描目标: `").append(sourceLabel).append("`\n");
        sb.append("- 引擎: `").append(text(result.getAnalyzerVersion(), "unknown"))
                .append("`（requested=").append(text(result.getRequestedEngine(), "-"))
                .append(", effective=").append(text(result.getEffectiveEngine(), "-")).append("）\n");
        sb.append("- 规则包: `").append(text(result.getModelPackVersion(), "-")).append("`\n");
        sb.append("- 运行标识: `").append(text(result.getAnalysisRunId(), "-")).append("`\n");
        if (result.getMetrics() != null) {
            Map<String, Object> stage = result.getMetrics().getStageMetrics();
            sb.append("- 制品数: ").append(intOf(stage, "artifactCount"))
                    .append("，命中规则数: ").append(intOf(stage, "matchedRuleCount"))
                    .append("，启用规则数: ").append(intOf(stage, "enabledRuleCount"))
                    .append("，耗时: ").append(result.getMetrics().getElapsedMs()).append("ms\n");
        }
        sb.append("\n## 结果概览\n\n");
        sb.append("| 严重度 | 数量 |\n|---|---|\n");
        if (findings.isEmpty()) {
            sb.append("| - | 0 |\n");
        } else {
            for (Map.Entry<String, Integer> entry : countBySeverity(findings).entrySet()) {
                sb.append("| ").append(entry.getKey()).append(" | ").append(entry.getValue()).append(" |\n");
            }
            sb.append("\n**合计: ").append(findings.size()).append(" 个发现**\n");
        }

        sb.append("\n## 发现列表\n");
        int index = 1;
        for (Object raw : findings) {
            if (!(raw instanceof Map)) {
                continue;
            }
            Map<?, ?> finding = (Map<?, ?>) raw;
            sb.append("\n### ").append(index++).append(". [")
                    .append(text(String.valueOf(finding.get("severity")), "UNKNOWN")).append("] ")
                    .append(text(String.valueOf(finding.get("ruleName")), "-"))
                    .append("（`").append(text(String.valueOf(finding.get("ruleCode")), "-")).append("`）\n\n");
            sb.append("- 位置: `").append(text(String.valueOf(finding.get("file")), "-"))
                    .append(":").append(finding.get("line") == null ? "-" : finding.get("line")).append("`\n");
            if (finding.get("methodName") != null) {
                sb.append("- 方法: `").append(finding.get("methodName")).append("`\n");
            }
            sb.append("- 证明状态: ").append(text(String.valueOf(finding.get("proofStatus")), "CANDIDATE"));
            Object confidence = finding.get("confidenceScore");
            if (confidence instanceof Number) {
                sb.append("（置信度 ").append(((Number) confidence).doubleValue()).append("）");
            }
            sb.append("\n");
            Object evidence = finding.get("evidence");
            if (evidence instanceof List && !((List<?>) evidence).isEmpty()) {
                sb.append("- 证据链:\n");
                appendEvidence(sb, (List<?>) evidence);
            }
        }

        if (result.getWarnings() != null && !result.getWarnings().isEmpty()) {
            sb.append("\n## 警告\n\n");
            for (Object warning : result.getWarnings()) {
                sb.append("- ").append(compactJson(warning)).append("\n");
            }
        }

        Files.createDirectories(target.toAbsolutePath().getParent());
        Files.write(target, sb.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static void appendEvidence(StringBuilder sb, List<?> evidence) {
        for (Object step : evidence) {
            if (step instanceof Map) {
                Map<?, ?> map = (Map<?, ?>) step;
                sb.append("  - `").append(text(String.valueOf(map.get("kind")), "evidence")).append("` ");
                Object description = map.get("description");
                if (description != null) {
                    sb.append(String.valueOf(description).replace("\n", " ⏎ "));
                } else {
                    sb.append(compactJson(step));
                }
                Object file = map.get("file");
                if (file != null) {
                    sb.append("（").append(file).append(":").append(map.get("line") == null ? "-" : map.get("line")).append("）");
                }
                sb.append("\n");
            } else {
                sb.append("  - ").append(compactJson(step)).append("\n");
            }
        }
    }

    private static void sortFindingsBySeverity(List<Object> findings) {
        findings.sort((left, right) -> {
            int leftOrder = severityOrder(left);
            int rightOrder = severityOrder(right);
            if (leftOrder != rightOrder) {
                return Integer.compare(leftOrder, rightOrder);
            }
            return String.valueOf(field(left, "file")).compareTo(String.valueOf(field(right, "file")));
        });
    }

    private static int severityOrder(Object finding) {
        String severity = String.valueOf(field(finding, "severity")).toUpperCase();
        int index = SEVERITY_ORDER.indexOf(severity);
        return index >= 0 ? index : SEVERITY_ORDER.size();
    }

    private static Map<String, Integer> countBySeverity(List<Object> findings) {
        Map<String, Integer> counts = new LinkedHashMap<String, Integer>();
        for (String severity : SEVERITY_ORDER) {
            counts.put(severity, 0);
        }
        for (Object finding : findings) {
            String severity = String.valueOf(field(finding, "severity")).toUpperCase();
            if (!counts.containsKey(severity)) {
                counts.put(severity, 0);
            }
            counts.put(severity, counts.get(severity) + 1);
        }
        counts.values().removeIf(count -> count == 0);
        return counts;
    }

    private static Object field(Object finding, String key) {
        return finding instanceof Map ? ((Map<?, ?>) finding).get(key) : null;
    }

    private static int intOf(Map<String, Object> stage, String key) {
        Object value = stage == null ? null : stage.get(key);
        return value instanceof Number ? ((Number) value).intValue() : 0;
    }

    private static String text(String value, String fallback) {
        return value == null || "null".equals(value) || value.trim().isEmpty() ? fallback : value;
    }

    private static String compactJson(Object value) {
        try {
            return MAPPER.writeValueAsString(value);
        } catch (Exception e) {
            return String.valueOf(value);
        }
    }
}
