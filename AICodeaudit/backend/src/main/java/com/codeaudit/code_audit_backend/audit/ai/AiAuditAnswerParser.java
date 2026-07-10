package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSONObject;
import lombok.extern.slf4j.Slf4j;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Slf4j
public final class AiAuditAnswerParser {

    /** 兼容已闭合的 &lt;think&gt; / &lt;redacted_thinking&gt;。 */
    private static final Pattern THINK_CLOSED_PATTERN =
            Pattern.compile("(?is)<(?:think|redacted_thinking)\\b[^>]*>.*?</(?:think|redacted_thinking)>");
    /** 未闭合思考标签：从开标签到文末。 */
    private static final Pattern THINK_UNCLOSED_PATTERN =
            Pattern.compile("(?is)<(?:think|redacted_thinking)\\b[^>]*>(.*)$");

    private static final Pattern IS_VULNERABLE_PATTERN =
            Pattern.compile("(?is)\"is_vulnerable\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");

    private static final Pattern STATUS_PATTERN =
            Pattern.compile("(?is)\"status\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");

    private static final Pattern METHOD_PATTERN =
            Pattern.compile("(?is)\"method\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");

    private static final Pattern TEXT_FIELD_PATTERN = Pattern.compile(
            "(?ims)(?:^|\\n)\\s*(?:[-*]\\s*)?(is_vulnerable|isVulnerable|propagation_path|core_risk_file|call_stack_details|fix_suggestions|status|method)\\s*[:：]\\s*(.*?)\\s*(?=(?:\\n\\s*(?:[-*]\\s*)?(?:is_vulnerable|isVulnerable|propagation_path|core_risk_file|call_stack_details|fix_suggestions|status|method)\\s*[:：])|\\z)"
    );

    private static final List<String> POSITIVE_CONCLUSION_HINTS = Arrays.asList(
            "存在漏洞", "确认为漏洞", "漏洞成立", "是漏洞", "可被利用", "可以利用", "vulnerable", "true positive"
    );
    private static final List<String> NEGATIVE_CONCLUSION_HINTS = Arrays.asList(
            "不是漏洞", "未发现漏洞", "漏洞不成立", "误报", "false positive", "not vulnerable", "no vulnerability"
    );
    private static final List<String> UNCERTAIN_CONCLUSION_HINTS = Arrays.asList(
            "还不确定", "无法确认", "需要更多代码", "需要补充代码", "insufficient context", "uncertain"
    );

    private AiAuditAnswerParser() {
    }

    public static ParsedAiAnswer parse(String fullAnswer) {
        if (fullAnswer == null || fullAnswer.trim().isEmpty()) {
            return ParsedAiAnswer.empty();
        }
        String cleanAnswer = stripThinkTags(fullAnswer.trim());
        String jsonStr = stripCodeFence(cleanAnswer);
        String isVulnerable = null;
        String propagationPath = null;
        String coreRiskFile = null;
        String callStackDetails = null;
        String fixSuggestions = null;
        String status = null;
        String method = null;
        try {
            JSONObject aiResult = parseJsonObject(jsonStr);
            if (aiResult != null) {
                isVulnerable = firstNonBlank(
                        aiResult.getString("is_vulnerable"),
                        aiResult.getString("isVulnerable"));
                propagationPath = aiResult.getString("propagation_path");
                coreRiskFile = aiResult.getString("core_risk_file");
                callStackDetails = objectToCompactText(aiResult.get("call_stack_details"));
                fixSuggestions = objectToCompactText(aiResult.get("fix_suggestions"));
                status = aiResult.getString("status");
                method = aiResult.getString("method");
            }
        } catch (Exception jsonEx) {
            log.warn("AI结果JSON解析失败，将尝试正则/文本兜底: {} preview={}",
                    jsonEx.getMessage(), previewForLog(jsonStr, 300));
        }
        if (isBlank(isVulnerable)) {
            isVulnerable = unescapeJsonString(matchFirst(IS_VULNERABLE_PATTERN, jsonStr));
        }
        if (isBlank(status)) {
            status = unescapeJsonString(matchFirst(STATUS_PATTERN, jsonStr));
        }
        if (isBlank(method)) {
            method = unescapeJsonString(matchFirst(METHOD_PATTERN, jsonStr));
        }
        if (isBlank(isVulnerable)) {
            isVulnerable = extractTextField(jsonStr, "is_vulnerable", "isVulnerable");
        }
        if (isBlank(isVulnerable)) {
            isVulnerable = extractStructuredField(jsonStr,
                    "is_vulnerable", "isVulnerable", "结论", "漏洞结论", "审计结论", "是否漏洞", "是否存在漏洞");
        }
        if (isBlank(propagationPath)) {
            propagationPath = extractTextField(jsonStr, "propagation_path");
        }
        if (isBlank(propagationPath)) {
            propagationPath = extractStructuredField(jsonStr, "propagation_path", "传播路径", "调用路径");
        }
        if (isBlank(coreRiskFile)) {
            coreRiskFile = extractTextField(jsonStr, "core_risk_file");
        }
        if (isBlank(coreRiskFile)) {
            coreRiskFile = extractStructuredField(jsonStr, "core_risk_file", "核心风险文件", "关键文件", "风险文件");
        }
        if (isBlank(callStackDetails)) {
            callStackDetails = extractTextField(jsonStr, "call_stack_details");
        }
        if (isBlank(callStackDetails)) {
            callStackDetails = extractStructuredField(jsonStr,
                    "call_stack_details", "调用栈", "调用链详情", "证据", "依据", "分析依据", "evidence");
        }
        if (isBlank(fixSuggestions)) {
            fixSuggestions = extractTextField(jsonStr, "fix_suggestions");
        }
        if (isBlank(fixSuggestions)) {
            fixSuggestions = firstNonBlank(
                    extractStructuredField(jsonStr, "fix_suggestions", "修复建议", "修复方案"),
                    extractStructuredField(jsonStr, "recommendation", "建议", "处置建议"));
        }
        if (isBlank(status)) {
            status = extractTextField(jsonStr, "status");
        }
        if (isBlank(status)) {
            status = extractStructuredField(jsonStr, "status", "状态");
        }
        if (isBlank(method)) {
            method = extractTextField(jsonStr, "method");
        }
        if (isBlank(method)) {
            method = extractStructuredField(jsonStr, "method", "方法", "风险方法");
        }
        if (isBlank(isVulnerable)) {
            isVulnerable = inferConclusionFromText(cleanAnswer);
        }
        return new ParsedAiAnswer(
                cleanAnswer,
                blankToNull(isVulnerable),
                blankToNull(propagationPath),
                blankToNull(coreRiskFile),
                blankToNull(callStackDetails),
                blankToNull(fixSuggestions),
                blankToNull(status),
                blankToNull(method)
        );
    }

    /** 日志预览：压缩空白并截断，避免刷屏。 */
    public static String previewForLog(String text, int maxChars) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String compact = text.replaceAll("\\s+", " ").trim();
        if (compact.length() <= maxChars) {
            return compact;
        }
        return compact.substring(0, maxChars) + "...(truncated)";
    }

    /**
     * 去掉思考标签：优先保留 </think> 之后的正文；
     * 若全文都在思考标签内（含未闭合），则提取标签内正文，避免落库为空。
     */
    static String stripThinkTags(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String withoutClosed = THINK_CLOSED_PATTERN.matcher(text).replaceAll("").trim();
        if (!withoutClosed.isEmpty()) {
            Matcher unclosed = THINK_UNCLOSED_PATTERN.matcher(withoutClosed);
            if (unclosed.find()) {
                String body = unclosed.group(1);
                return body != null ? body.trim() : "";
            }
            return withoutClosed;
        }
        // 全文均在已闭合 think 内：回收标签内正文
        Matcher inner = Pattern.compile(
                "(?is)<(?:think|redacted_thinking)\\b[^>]*>(.*?)</(?:think|redacted_thinking)>").matcher(text);
        StringBuilder recovered = new StringBuilder();
        while (inner.find()) {
            String part = inner.group(1);
            if (part == null || part.trim().isEmpty()) {
                continue;
            }
            if (recovered.length() > 0) {
                recovered.append('\n');
            }
            recovered.append(part.trim());
        }
        return recovered.toString().trim();
    }

    private static String stripCodeFence(String text) {
        if (text == null) {
            return "";
        }
        String jsonStr = text.trim();
        if (jsonStr.startsWith("```")) {
            jsonStr = jsonStr.replaceAll("(?s)^```[a-zA-Z0-9_-]*\\s*", "");
            jsonStr = jsonStr.replaceAll("(?s)```\\s*$", "");
            jsonStr = jsonStr.trim();
        }
        return jsonStr;
    }

    private static JSONObject parseJsonObject(String jsonStr) {
        if (jsonStr == null || jsonStr.isEmpty()) {
            return null;
        }
        try {
            return JSONObject.parseObject(jsonStr);
        } catch (Exception ignored) {
            // fall through
        }
        int start = jsonStr.indexOf('{');
        int end = jsonStr.lastIndexOf('}');
        if (start >= 0 && end > start) {
            try {
                return JSONObject.parseObject(jsonStr.substring(start, end + 1));
            } catch (Exception ignored) {
                return null;
            }
        }
        return null;
    }

    private static String matchFirst(Pattern pattern, String text) {
        if (text == null || text.isEmpty()) {
            return null;
        }
        Matcher matcher = pattern.matcher(text);
        if (matcher.find()) {
            return matcher.group(1);
        }
        return null;
    }

    private static String extractTextField(String text, String... targetNames) {
        if (text == null || text.trim().isEmpty()) {
            return null;
        }
        List<String> nameList = Arrays.asList(targetNames);
        Matcher matcher = TEXT_FIELD_PATTERN.matcher(text);
        while (matcher.find()) {
            String fieldName = matcher.group(1);
            if (!nameList.contains(fieldName)) {
                continue;
            }
            return normalizeTextFieldValue(matcher.group(2));
        }
        return null;
    }

    private static String normalizeTextFieldValue(String value) {
        if (value == null) {
            return null;
        }
        String normalized = value.trim();
        if ((normalized.startsWith("```") && normalized.endsWith("```"))
                || (normalized.startsWith("`") && normalized.endsWith("`"))) {
            normalized = stripCodeFence(normalized);
        }
        return normalized.trim();
    }

    private static String extractStructuredField(String text, String... labels) {
        if (text == null || text.trim().isEmpty() || labels == null || labels.length == 0) {
            return null;
        }
        Map<String, String> extracted = extractStructuredFields(text);
        for (String label : labels) {
            String value = extracted.get(label);
            if (!isBlank(value)) {
                return value;
            }
        }
        return null;
    }

    private static Map<String, String> extractStructuredFields(String text) {
        Map<String, String> result = new LinkedHashMap<String, String>();
        String[] lines = text.split("\\r?\\n");
        String currentLabel = null;
        StringBuilder buffer = new StringBuilder();
        for (String line : lines) {
            String normalized = normalizeFieldLine(line);
            String matchedLabel = matchStructuredLabel(normalized);
            if (matchedLabel != null) {
                flushStructuredField(result, currentLabel, buffer);
                currentLabel = matchedLabel;
                buffer.setLength(0);
                String rest = extractFieldRest(normalized, matchedLabel);
                if (!isBlank(rest)) {
                    buffer.append(rest.trim());
                }
                continue;
            }
            if (currentLabel == null) {
                continue;
            }
            if (!line.trim().isEmpty()) {
                if (buffer.length() > 0) {
                    buffer.append('\n');
                }
                buffer.append(line.trim());
            } else if (buffer.length() > 0) {
                buffer.append('\n');
            }
        }
        flushStructuredField(result, currentLabel, buffer);
        return result;
    }

    private static void flushStructuredField(Map<String, String> result, String currentLabel, StringBuilder buffer) {
        if (currentLabel == null) {
            return;
        }
        String value = normalizeTextFieldValue(buffer.toString());
        if (!isBlank(value) && !result.containsKey(currentLabel)) {
            result.put(currentLabel, value);
        }
    }

    private static String normalizeFieldLine(String line) {
        if (line == null) {
            return "";
        }
        return line
                .replaceFirst("^\\s*[-*+]\\s*", "")
                .replaceFirst("^\\s*\\d+[.)]\\s*", "")
                .replaceFirst("^\\s*#{1,6}\\s*", "")
                .replace("**", "")
                .replace("__", "")
                .trim();
    }

    private static String matchStructuredLabel(String normalizedLine) {
        if (normalizedLine == null || normalizedLine.isEmpty()) {
            return null;
        }
        String[] labels = new String[] {
                "is_vulnerable", "isVulnerable", "结论", "漏洞结论", "审计结论", "是否漏洞", "是否存在漏洞",
                "propagation_path", "传播路径", "调用路径",
                "core_risk_file", "核心风险文件", "关键文件", "风险文件",
                "call_stack_details", "调用栈", "调用链详情", "证据", "依据", "分析依据", "evidence",
                "fix_suggestions", "修复建议", "修复方案",
                "recommendation", "建议", "处置建议",
                "status", "状态",
                "method", "方法", "风险方法"
        };
        for (String label : labels) {
            Pattern pattern = Pattern.compile("^" + Pattern.quote(label) + "\\s*[:：].*$", Pattern.CASE_INSENSITIVE);
            if (pattern.matcher(normalizedLine).matches()) {
                return label;
            }
        }
        return null;
    }

    private static String extractFieldRest(String normalizedLine, String label) {
        if (normalizedLine == null || label == null) {
            return null;
        }
        Matcher matcher = Pattern.compile("^" + Pattern.quote(label) + "\\s*[:：]\\s*(.*)$",
                Pattern.CASE_INSENSITIVE).matcher(normalizedLine);
        if (matcher.matches()) {
            return matcher.group(1);
        }
        return null;
    }

    private static String inferConclusionFromText(String text) {
        if (isBlank(text)) {
            return null;
        }
        String lower = text.toLowerCase();
        if (containsAny(lower, UNCERTAIN_CONCLUSION_HINTS)) {
            return "还不确定";
        }
        if (containsAny(lower, NEGATIVE_CONCLUSION_HINTS)) {
            return "不是漏洞";
        }
        if (containsAny(lower, POSITIVE_CONCLUSION_HINTS)) {
            return "存在漏洞";
        }
        return null;
    }

    private static boolean containsAny(String text, List<String> parts) {
        if (text == null || parts == null) {
            return false;
        }
        for (String part : parts) {
            if (part != null && !part.isEmpty() && text.contains(part.toLowerCase())) {
                return true;
            }
        }
        return false;
    }

    private static String objectToCompactText(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof String) {
            return ((String) value).trim();
        }
        return String.valueOf(value).trim();
    }

    private static String unescapeJsonString(String value) {
        if (value == null) {
            return null;
        }
        return value
                .replace("\\\"", "\"")
                .replace("\\n", "\n")
                .replace("\\t", "\t")
                .replace("\\\\", "\\")
                .trim();
    }

    private static String firstNonBlank(String a, String b) {
        if (!isBlank(a)) {
            return a.trim();
        }
        if (!isBlank(b)) {
            return b.trim();
        }
        return null;
    }

    private static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private static String blankToNull(String value) {
        return isBlank(value) ? null : value.trim();
    }

    public static final class ParsedAiAnswer {
        public final String cleanAnswer;
        public final String isVulnerable;
        public final String propagationPath;
        public final String coreRiskFile;
        public final String callStackDetails;
        public final String fixSuggestions;
        public final String status;
        public final String method;

        ParsedAiAnswer(String cleanAnswer, String isVulnerable, String propagationPath,
                       String coreRiskFile, String callStackDetails, String fixSuggestions,
                       String status, String method) {
            this.cleanAnswer = cleanAnswer;
            this.isVulnerable = isVulnerable;
            this.propagationPath = propagationPath;
            this.coreRiskFile = coreRiskFile;
            this.callStackDetails = callStackDetails;
            this.fixSuggestions = fixSuggestions;
            this.status = status;
            this.method = method;
        }

        static ParsedAiAnswer empty() {
            return new ParsedAiAnswer("", null, null, null, null, null, null, null);
        }

        public boolean needsMoreCode() {
            return "processing".equalsIgnoreCase(status) && method != null && !method.trim().isEmpty();
        }

        /** 分段审计：模型声明仍需更多上下文（可不带 method）。 */
        public boolean wantsContinue() {
            return "processing".equalsIgnoreCase(status);
        }

        /**
         * 分段轮询：结论为「还不确定」时也应继续下一批（即使 status 误标为 success）。
         */
        public boolean isUncertainConclusion() {
            if (isVulnerable == null || isVulnerable.trim().isEmpty()) {
                return false;
            }
            String v = isVulnerable.trim().toLowerCase();
            for (String hint : UNCERTAIN_CONCLUSION_HINTS) {
                if (hint != null && !hint.isEmpty() && v.contains(hint.toLowerCase())) {
                    return true;
                }
            }
            return false;
        }

        /**
         * 分段轮询是否应继续发送下一批：status=processing，或结论仍为「还不确定」。
         */
        public boolean shouldContinueSegmented() {
            return wantsContinue() || isUncertainConclusion();
        }

        public boolean hasFinalConclusion() {
            if (isVulnerable == null || isVulnerable.trim().isEmpty()) {
                return false;
            }
            if ("processing".equalsIgnoreCase(status)) {
                return false;
            }
            // 「还不确定」不是最终结论，分段场景应继续轮询
            return !isUncertainConclusion();
        }

        /**
         * 是否具备可展示的结构化结论（JSON 或固定字段），而非仅从长文推断出的结论词。
         * 用于决定是否触发「结构化补全」重试。
         */
        public boolean hasStructuredConclusion() {
            if (!hasFinalConclusion()) {
                return false;
            }
            // 至少还有一个支撑字段，或正文本身像 JSON / 固定字段文本
            boolean hasSupportField =
                    !isBlank(propagationPath)
                            || !isBlank(coreRiskFile)
                            || !isBlank(callStackDetails)
                            || !isBlank(fixSuggestions)
                            || !isBlank(status);
            if (hasSupportField) {
                return true;
            }
            String body = cleanAnswer != null ? cleanAnswer : "";
            if (body.contains("\"is_vulnerable\"") || body.contains("is_vulnerable:")) {
                return true;
            }
            // 仅有推断出的结论词、无字段 → 视为非结构化
            return false;
        }
    }
}
