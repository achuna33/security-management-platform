package com.codeaudit.code_audit_backend.finding;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * 台账 AI 结论所基于的扫描任务（纯解析，无 Spring 依赖）。
 *
 * <p>台账的 AI 结论跨版本沿用：合并与回填都不比对代码。详情页据此提示「此结论基于任务 #488 的代码，
 * 该漏洞在任务 #500 再次报出」——取 {@code aiAuditResult} JSON 里 {@code pathResults[].auditTaskId}
 * 的最大值（多条路径分批审计时，最近一次审计所基于的任务最可信）。</p>
 *
 * <p>解析失败、没有 pathResults、或里面没有任何 auditTaskId，一律返回 null——取不到就说取不到，
 * 不退回台账的 lastSeenTaskId 冒充「审计所基于的任务」。</p>
 */
public final class FindingAuditTaskRef {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final int PATH_RESULTS_SCAN_LIMIT = 256;

    private FindingAuditTaskRef() {
    }

    /** aiAuditResult JSON 里 pathResults[].auditTaskId 的最大值；解析失败为 null。 */
    public static Long latestAuditedTaskId(String aiAuditResult) {
        if (aiAuditResult == null || aiAuditResult.trim().isEmpty()) {
            return null;
        }
        try {
            JsonNode root = MAPPER.readTree(aiAuditResult);
            JsonNode pathResults = root == null ? null : root.get("pathResults");
            if (pathResults == null || !pathResults.isArray() || pathResults.size() == 0) {
                return null;
            }
            Long latest = null;
            int scanned = 0;
            for (JsonNode path : pathResults) {
                if (scanned++ >= PATH_RESULTS_SCAN_LIMIT) {
                    break;
                }
                Long taskId = taskIdOf(path == null ? null : path.get("auditTaskId"));
                if (taskId != null && (latest == null || taskId > latest)) {
                    latest = taskId;
                }
            }
            return latest;
        } catch (Exception ex) {
            // 非 JSON / 半截 JSON：与结论解析同一处理——按取不到处理
            return null;
        }
    }

    private static Long taskIdOf(JsonNode node) {
        if (node == null || node.isNull()) {
            return null;
        }
        if (node.isNumber()) {
            // 任务 id 是整数；小数按截断处理，非有限值视为取不到
            double value = node.asDouble();
            if (Double.isNaN(value) || Double.isInfinite(value)) {
                return null;
            }
            return (long) value;
        }
        if (node.isTextual()) {
            String text = node.asText().trim();
            if (text.isEmpty()) {
                return null;
            }
            try {
                return Long.parseLong(text);
            } catch (NumberFormatException ex) {
                return null;
            }
        }
        return null;
    }
}
