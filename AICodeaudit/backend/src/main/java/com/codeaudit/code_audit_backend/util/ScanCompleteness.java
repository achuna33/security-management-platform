package com.codeaudit.code_audit_backend.util;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Value;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 扫描完整性解读：读 {@code audit_tasks.result_summary} 的 {@code completeness} 与 {@code warnings[]}，
 * 回答「这次扫全了吗、哪些类别没完成」。
 *
 * <p>口径与前端 CodeAuditPage 扫描完成通知一致：{@code completeness} 不是 COMPLETE 就算没扫全；
 * 即便写成 COMPLETE，只要带着截断 / 超时 / 解析失败 / 执行失败类的告警，也按没扫全处理。
 * 没有摘要或摘要读不出来时如实返回 {@link Level#UNKNOWN}——没有记录不能当作完整。
 * 报告的「扫描完整性」小节与仪表盘的「扫描不完整的系统数」共用这一份解读，两处口径不会分叉。</p>
 */
public final class ScanCompleteness {

    public enum Level {
        COMPLETE,
        PARTIAL,
        FAILED,
        /** 没有摘要、摘要不是 JSON 对象，或没有 completeness 字段。 */
        UNKNOWN
    }

    /** 一条扫描告警；{@code code} 可为空（纯文本告警），{@code count} 可为空。 */
    @Value
    public static class Warning {
        String code;
        String message;
        Integer count;
    }

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** 未记录任何原因时的兜底类别。 */
    public static final String UNKNOWN_REASON = "未记录扫描完整性";
    static final String UNSPECIFIED_REASON = "未说明的未完成类别";
    static final String FAILED_REASON = "扫描阶段失败";

    /** 引擎会写入的告警码 → 中文类别。未收录的码退回告警自带的说明，再退回原始码，不猜测。 */
    private static final Map<String, String> CATEGORY_LABELS;

    /** 告警码里出现这些片段，代表有范围没被分析到。 */
    private static final String[] INCOMPLETE_CODE_MARKERS = {
            "TRUNCATED", "TIMEOUT", "PARSE_ERROR", "FAILED", "OMITTED", "INCOMPLETE",
            "COVERAGE_PARTIAL", "COVERAGE_MISSING"
    };

    static {
        Map<String, String> labels = new LinkedHashMap<String, String>();
        labels.put("TAINT_QUERY_TRUNCATED", "调用链查询被截断");
        labels.put("TAINT_QUERY_TIMEOUT", "调用链查询超时");
        labels.put("SAST_RULE_QUERY_TIMEOUT", "规则查询超时");
        labels.put("SAST_RULE_STAGE_TIMEOUT", "规则阶段执行超时");
        labels.put("SAST_RULE_EXECUTION_FAILED", "规则执行失败");
        labels.put("PHP_PARSE_ERRORS", "部分文件解析失败");
        labels.put("PARSE_ERROR", "部分文件解析失败");
        labels.put("CALL_GRAPH_INCOMPLETE", "调用图不完整");
        labels.put("CALL_GRAPH_INCREMENTAL_FAILED", "增量调用图构建失败");
        labels.put("TAINT_TRACKING_FAILED", "污点追踪执行失败");
        labels.put("ARTIFACT_TAINT_TRACKING_FAILED", "制品污点追踪失败");
        labels.put("SAST_FINDING_PERSIST_FAILURES_OMITTED", "部分发现未能落库");
        labels.put("ARTIFACT_FINDING_PERSIST_FAILED", "发现落库失败");
        labels.put("ARTIFACT_EVIDENCE_PERSIST_FAILED", "证据落库失败");
        labels.put("AI_MEM_COVERAGE_PARTIAL", "AI 巡检覆盖不完整");
        labels.put("AI_MEM_COVERAGE_MISSING", "AI 巡检覆盖缺失");
        CATEGORY_LABELS = Collections.unmodifiableMap(labels);
    }

    private final Long taskId;
    private final Level level;
    private final List<Warning> warnings;
    /** 摘要存在但读不出来时的说明；正常为 null。 */
    private final String parseError;

    private ScanCompleteness(Long taskId, Level level, List<Warning> warnings, String parseError) {
        this.taskId = taskId;
        this.level = level;
        this.warnings = Collections.unmodifiableList(new ArrayList<Warning>(warnings));
        this.parseError = parseError;
    }

    /**
     * 解析一次扫描任务的结果摘要。
     *
     * @param resultSummaryJson {@code audit_tasks.result_summary} 原文，可为空
     * @param taskId            摘要所属的扫描任务，只用于回查
     */
    public static ScanCompleteness parse(String resultSummaryJson, Long taskId) {
        if (!hasText(resultSummaryJson)) {
            return new ScanCompleteness(taskId, Level.UNKNOWN, Collections.<Warning>emptyList(), null);
        }
        JsonNode root;
        try {
            root = MAPPER.readTree(resultSummaryJson.trim());
        } catch (Exception e) {
            return new ScanCompleteness(taskId, Level.UNKNOWN, Collections.<Warning>emptyList(), "扫描摘要不是合法 JSON");
        }
        if (root == null || !root.isObject()) {
            return new ScanCompleteness(taskId, Level.UNKNOWN, Collections.<Warning>emptyList(), "扫描摘要不是 JSON 对象");
        }
        JsonNode analysis = root.get("analysis");
        // 完整性与告警写在摘要顶层；个别形态只写在 analysis 段里时退回那里读
        JsonNode completenessNode = root.hasNonNull("completeness") ? root.get("completeness")
                : analysis != null && analysis.isObject() ? analysis.get("completeness") : null;
        JsonNode warningsNode = root.hasNonNull("warnings") ? root.get("warnings")
                : analysis != null && analysis.isObject() && analysis.hasNonNull("warnings")
                ? analysis.get("warnings") : null;
        return new ScanCompleteness(taskId, parseLevel(completenessNode), parseWarnings(warningsNode), null);
    }

    private static Level parseLevel(JsonNode node) {
        if (node == null || !node.isValueNode()) {
            return Level.UNKNOWN;
        }
        String value = node.asText().trim().toUpperCase(Locale.ROOT);
        for (Level level : Level.values()) {
            if (level.name().equals(value)) {
                return level;
            }
        }
        return Level.UNKNOWN;
    }

    private static List<Warning> parseWarnings(JsonNode node) {
        List<Warning> warnings = new ArrayList<Warning>();
        if (node == null || !node.isArray()) {
            return warnings;
        }
        for (JsonNode item : node) {
            if (item == null || item.isNull()) {
                continue;
            }
            if (item.isObject()) {
                Warning warning = new Warning(text(item.get("code")), text(item.get("message")), count(item.get("count")));
                if (warning.getCode() != null || warning.getMessage() != null) {
                    warnings.add(warning);
                }
            } else if (item.isTextual()) {
                String text = item.asText().trim();
                if (!text.isEmpty()) {
                    warnings.add(new Warning(null, text, null));
                }
            }
            // 数字、布尔等既没有码也没有说明的项不构成告警
        }
        return warnings;
    }

    private static String text(JsonNode node) {
        if (node == null || node.isNull() || !node.isValueNode()) {
            return null;
        }
        String text = node.asText().trim();
        return text.isEmpty() || "null".equals(text) ? null : text;
    }

    private static Integer count(JsonNode node) {
        return node != null && node.isNumber() && node.asInt() > 0 ? Integer.valueOf(node.asInt()) : null;
    }

    /** 这次扫描是否有范围没被分析到：完整性不是 COMPLETE，或带着截断 / 解析失败类的告警。 */
    public boolean isIncomplete() {
        return level != Level.COMPLETE || !reasonLabels().isEmpty();
    }

    public boolean isFailed() {
        return level == Level.FAILED;
    }

    /** 摘要所属的扫描任务；没有扫描任务时为 null。 */
    public Long getTaskId() {
        return taskId;
    }

    public Level getLevel() {
        return level;
    }

    /** 引擎附带的告警，原样保留（含提示类的）。 */
    public List<Warning> getWarnings() {
        return warnings;
    }

    /** 摘要存在但读不出来时的说明；正常为 null。 */
    public String getParseError() {
        return parseError;
    }

    /**
     * 未完成的类别，按首次出现的顺序去重。
     * 完整性不是 COMPLETE 时，引擎附带的告警都算原因；写成 COMPLETE 时只认截断 / 解析失败类的告警码。
     */
    public List<String> reasonLabels() {
        List<String> labels = new ArrayList<String>();
        if (level == Level.UNKNOWN) {
            labels.add(UNKNOWN_REASON);
            return labels;
        }
        boolean incompleteByLevel = level == Level.PARTIAL || level == Level.FAILED;
        for (Warning warning : warnings) {
            if (incompleteByLevel || isIncompleteWarningCode(warning.getCode())) {
                String label = categoryLabel(warning.getCode(), warning.getMessage());
                if (!labels.contains(label)) {
                    labels.add(label);
                }
            }
        }
        if (labels.isEmpty() && incompleteByLevel) {
            labels.add(level == Level.FAILED ? FAILED_REASON : UNSPECIFIED_REASON);
        }
        return labels;
    }

    /** 某个未完成类别的计数：告警带 count 的求和，没带的按告警条数计。 */
    public Integer reasonCount(String label) {
        if (label == null) {
            return null;
        }
        boolean incompleteByLevel = level == Level.PARTIAL || level == Level.FAILED;
        int total = 0;
        boolean seen = false;
        for (Warning warning : warnings) {
            if (!(incompleteByLevel || isIncompleteWarningCode(warning.getCode()))
                    || !label.equals(categoryLabel(warning.getCode(), warning.getMessage()))) {
                continue;
            }
            seen = true;
            total += warning.getCount() == null ? 1 : warning.getCount();
        }
        return seen ? Integer.valueOf(total) : null;
    }

    /** 告警码 → 中文类别；未收录的码优先用告警自带的说明，其次原样返回。 */
    public static String categoryLabel(String code, String message) {
        if (hasText(code)) {
            String known = CATEGORY_LABELS.get(code.trim().toUpperCase(Locale.ROOT));
            if (known != null) {
                return known;
            }
        }
        if (hasText(message)) {
            return message.trim();
        }
        return hasText(code) ? code.trim() : UNSPECIFIED_REASON;
    }

    /** 告警码是否属于「有范围没被分析到」的那一类（截断、超时、解析失败、执行失败、结果被省略）。 */
    public static boolean isIncompleteWarningCode(String code) {
        if (!hasText(code)) {
            return false;
        }
        String upper = code.trim().toUpperCase(Locale.ROOT);
        for (String marker : INCOMPLETE_CODE_MARKERS) {
            if (upper.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }
}
