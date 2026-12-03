package com.codeaudit.code_audit_backend.finding;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 通报载荷的修复建议判别（结果体验 v2 TODO-240，与前端 {@code frontend/src/utils/repairAdvice.ts}
 * 的 {@code hasRepairAdvice} / {@code extractAiFixSuggestions} 同源）：
 * 引擎工厂把规则名写进了 {@code recommendation}（DefaultEngineFindingFactory），还有几类占位句——
 * 这些都不是给人看的修复建议，通报到漏洞运营前一律过滤；规则建议无效时回填 AI 审计结果里的
 * {@code fix_suggestions}（能解析且非空时），再没有就不带 {@code fixSuggestion}。
 *
 * <p>纯函数、无 Spring 依赖。前端同款判别规则：空值、等于规则名（优先与规则目录的规则名集合比对，
 * 没有集合时退回与标题 / 漏洞名 / 规则名字段比对）、等于 4 句占位句，都不算建议。</p>
 */
public final class FindingFixSuggestion {

    /** 后端在规则没有修复建议时写入的占位句（含内部术语），不是给用户看的建议。 */
    static final List<String> PLACEHOLDER_ADVICE = Arrays.asList(
            "查看证据链并修复 Sink",
            "根据值流证据修复 Source 到 Sink 的传播路径",
            "参见规则描述中的修复建议。",
            "按 playbook 核对入口、鉴权、对象范围与副作用后修复。");

    /** AI 修复建议的字段名：与前端 aiAuditContent.ts 的 FIELD_ALIASES.fix_suggestions 同源。 */
    private static final List<String> AI_FIX_SUGGESTION_KEYS = Arrays.asList(
            "fix_suggestions", "修复建议", "修复方案");

    /** AI 修复建议条目为对象时的正文字段名（模型偶发输出 [{file, suggestion}] 形态）。 */
    private static final List<String> AI_FIX_ITEM_TEXT_KEYS = Arrays.asList(
            "suggestion", "suggestion_text", "fix", "text", "description", "建议", "说明");

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private FindingFixSuggestion() {
    }

    /**
     * 通报用的修复建议：规则建议有效就用它；否则回填 AI 审计结果里的修复建议（能解析且非空时）；
     * 都没有返回 null（调用方不设置 fixSuggestion，正文也不输出「修复建议」一节）。
     *
     * @param recommendation 规则建议原值（快照行 recommendation；可空）
     * @param title          漏洞标题（台账 title / 快照行 name；等于建议即视为占位）
     * @param vulnName       漏洞名（快照行 name；可空）
     * @param ruleName       规则名 / 规则键（可空；等于建议即视为占位）
     * @param ruleNames      规则目录的规则名集合（可空；缺失时只与记录自身字段比对）
     * @param aiAuditResult  AI 审计结果原文（可空；用于回填 fix_suggestions）
     */
    public static String resolve(String recommendation,
                                 String title,
                                 String vulnName,
                                 String ruleName,
                                 Collection<String> ruleNames,
                                 String aiAuditResult) {
        String ruleAdvice = trim(recommendation);
        if (isRealAdvice(ruleAdvice, title, vulnName, ruleName, ruleNames)) {
            return ruleAdvice;
        }
        return extractAiFixSuggestions(aiAuditResult, title, vulnName, ruleName, ruleNames);
    }

    /** 一段候选文字是否算「修复建议」：空、占位句、规则名（含与标题 / 漏洞名相同）都不算。 */
    static boolean isRealAdvice(String advice,
                                String title,
                                String vulnName,
                                String ruleName,
                                Collection<String> ruleNames) {
        if (advice == null || advice.isEmpty()) {
            return false;
        }
        if (ruleNames != null && ruleNames.contains(advice)) {
            return false;
        }
        for (String placeholder : PLACEHOLDER_ADVICE) {
            if (placeholder.trim().equals(advice)) {
                return false;
            }
        }
        Set<String> notAdvice = new LinkedHashSet<String>();
        addTrimmed(notAdvice, title);
        addTrimmed(notAdvice, vulnName);
        addTrimmed(notAdvice, ruleName);
        return !notAdvice.contains(advice);
    }

    /**
     * 从 AI 审计结果里取修复建议（{@code fix_suggestions} 或别名「修复建议」「修复方案」）。
     * 单路径结果取顶层字段；聚合结果（pathResults）顶层不提升修复建议，取代表路径的嵌套字段
     * （优先 representativePathId 指向的路径，其次首个「存在漏洞」路径）。条目本身是占位句
     * 或规则名时同样不算建议。取不到返回 null。
     */
    static String extractAiFixSuggestions(String aiAuditResult,
                                          String title,
                                          String vulnName,
                                          String ruleName,
                                          Collection<String> ruleNames) {
        JsonNode json = parse(aiAuditResult);
        if (json == null || !json.isObject()) {
            return null;
        }
        List<JsonNode> candidates = new ArrayList<JsonNode>();
        candidates.add(json);
        JsonNode representative = representativePathJson(json);
        if (representative != null) {
            candidates.add(representative);
        }
        for (JsonNode candidate : candidates) {
            for (String key : AI_FIX_SUGGESTION_KEYS) {
                JsonNode value = candidate.get(key);
                if (value == null || value.isNull()) {
                    continue;
                }
                String text = joinFixSuggestions(value);
                if (isRealAdvice(text, title, vulnName, ruleName, ruleNames)) {
                    return text;
                }
            }
        }
        return null;
    }

    /** 把 AI 的 fix_suggestions（字符串 / 数组 / 对象数组）规整成分号分隔的一段文字；没有返回空串。 */
    private static String joinFixSuggestions(JsonNode value) {
        if (value.isArray()) {
            StringBuilder joined = new StringBuilder();
            for (JsonNode item : value) {
                String text = pickItemText(item);
                if (!text.isEmpty()) {
                    if (joined.length() > 0) {
                        joined.append('；');
                    }
                    joined.append(text);
                }
            }
            return joined.toString();
        }
        return pickItemText(value);
    }

    private static String pickItemText(JsonNode item) {
        if (item == null || item.isNull()) {
            return "";
        }
        if (item.isValueNode()) {
            return trim(item.asText());
        }
        if (!item.isObject()) {
            return "";
        }
        for (String key : AI_FIX_ITEM_TEXT_KEYS) {
            JsonNode value = item.get(key);
            if (value != null && value.isValueNode() && !value.isNull()) {
                String text = trim(value.asText());
                if (!text.isEmpty()) {
                    return text;
                }
            }
        }
        return "";
    }

    /** 聚合结果里取代表路径的嵌套 JSON：优先 representativePathId 指向的路径，其次首个「存在漏洞」路径。 */
    private static JsonNode representativePathJson(JsonNode json) {
        JsonNode rows = json.get("pathResults");
        if (rows == null || !rows.isArray()) {
            return null;
        }
        List<JsonNode> recordRows = new ArrayList<JsonNode>();
        for (JsonNode row : rows) {
            if (row != null && row.isObject()) {
                recordRows.add(row);
            }
        }
        JsonNode representativeId = json.get("representativePathId");
        if (representativeId != null && !representativeId.isNull()) {
            for (JsonNode row : recordRows) {
                JsonNode pathId = row.get("pathId");
                JsonNode id = row.get("id");
                boolean matched = (pathId != null && pathId.asText().equals(representativeId.asText()))
                        || (id != null && id.asText().equals(representativeId.asText()));
                if (matched) {
                    return nestedParsedJson(row);
                }
            }
        }
        for (JsonNode row : recordRows) {
            JsonNode nested = nestedParsedJson(row);
            JsonNode isVulnerable = nested == null ? null : nested.get("is_vulnerable");
            if (nested != null && isVulnerable != null && isVulnerable.isValueNode()
                    && trim(isVulnerable.asText()).contains("存在漏洞")) {
                return nested;
            }
        }
        return null;
    }

    /** 路径行里内嵌的审计结果 JSON（aiAuditResult 字段，字符串形式的 JSON）；解析失败为 null。 */
    private static JsonNode nestedParsedJson(JsonNode row) {
        JsonNode nested = row.get("aiAuditResult");
        if (nested == null || !nested.isValueNode() || nested.isNull()) {
            return null;
        }
        return parse(nested.asText());
    }

    private static JsonNode parse(String json) {
        if (json == null || json.trim().isEmpty()) {
            return null;
        }
        try {
            return MAPPER.readTree(json);
        } catch (Exception ex) {
            return null;
        }
    }

    /** 与 String.prototype.trim() 等价的空白裁剪（含全角空格等）；null → 空串。 */
    private static String trim(String value) {
        if (value == null) {
            return "";
        }
        int start = 0;
        int end = value.length();
        while (start < end && isJsWhitespace(value.charAt(start))) {
            start++;
        }
        while (end > start && isJsWhitespace(value.charAt(end - 1))) {
            end--;
        }
        return value.substring(start, end);
    }

    private static boolean isJsWhitespace(char c) {
        return Character.isWhitespace(c) || Character.isSpaceChar(c) || c == '\uFEFF';
    }

    private static void addTrimmed(Set<String> target, String value) {
        String trimmed = trim(value);
        if (!trimmed.isEmpty()) {
            target.add(trimmed);
        }
    }

    /** 规则名集合的小工具：trim 去重、去空（SastRule 目录 → 判别集合的统一入口）。 */
    public static Set<String> normalizeRuleNames(Collection<String> ruleNames) {
        Set<String> normalized = new HashSet<String>();
        if (ruleNames == null) {
            return normalized;
        }
        for (String name : ruleNames) {
            String trimmed = trim(name);
            if (!trimmed.isEmpty()) {
                normalized.add(trimmed);
            }
        }
        return normalized;
    }
}
