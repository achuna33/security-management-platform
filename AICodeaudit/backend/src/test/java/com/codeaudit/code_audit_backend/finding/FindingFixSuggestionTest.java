package com.codeaudit.code_audit_backend.finding;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 通报载荷的修复建议判别（TODO-240 B9，与前端 repairAdvice.ts 同源）：
 * 规则名被过滤、占位句被过滤、正常建议保留、AI 建议回填。
 */
class FindingFixSuggestionTest {

    private static final Set<String> RULE_NAMES = new LinkedHashSet<String>(Arrays.asList(
            "XPath 注入检测", "SQL 注入检测", "FileReader-任意文件读取漏洞"));

    /* ═══════════════════ 规则名被过滤 ═══════════════════ */

    @Test
    void recommendationEqualToARuleNameIsFiltered() {
        // 默认引擎把规则名写进 recommendation（DefaultEngineFindingFactory）
        assertNull(FindingFixSuggestion.resolve(
                "XPath 注入检测", "OrderController.parse:L12.XPath 注入检测", null, null, RULE_NAMES, null),
                "与规则目录里的规则名相同：不算建议");
        // 没有规则目录时退回字段级比对：与规则名字段相同同样过滤
        assertNull(FindingFixSuggestion.resolve(
                "XPath 注入检测", "标题", "漏洞名", "XPath 注入检测", null, null));
    }

    /* ═══════════════════ 占位句被过滤 ═══════════════════ */

    @Test
    void placeholderSentencesAreFiltered() {
        for (String placeholder : new String[]{
                "查看证据链并修复 Sink",
                "根据值流证据修复 Source 到 Sink 的传播路径",
                "参见规则描述中的修复建议。",
                "按 playbook 核对入口、鉴权、对象范围与副作用后修复。"}) {
            assertNull(FindingFixSuggestion.resolve(placeholder, "标题", null, null, RULE_NAMES, null),
                    "占位句不算建议: " + placeholder);
        }
        // 首尾空白不参与：trim 后与占位句相同的也是占位
        assertNull(FindingFixSuggestion.resolve(" 查看证据链并修复 Sink ", "标题", null, null, RULE_NAMES, null));
        // 与标题 / 漏洞名相同的文案也不算
        assertNull(FindingFixSuggestion.resolve("SQL 注入", "SQL 注入", "SQL 注入", null, RULE_NAMES, null));
    }

    /* ═══════════════════ 正常建议保留 ═══════════════════ */

    @Test
    void realAdviceIsKept() {
        String advice = "限制读取目录，使用 Path.normalize 后校验仍位于允许的根目录内。";
        assertEquals(advice, FindingFixSuggestion.resolve(advice, "标题", "漏洞名", "规则名", RULE_NAMES, null));
        assertEquals(advice, FindingFixSuggestion.resolve(advice, "标题", "漏洞名", "规则名", null, null),
                "没有规则目录时同样保留");
    }

    /* ═══════════════════ AI 建议回填 ═══════════════════ */

    @Test
    void aiFixSuggestionBackfillsWhenRuleAdviceIsPlaceholder() {
        String ai = "{\"is_vulnerable\": \"存在漏洞！\", \"fix_suggestions\": [\"对查询参数做白名单校验，使用预编译语句。\"]}";
        assertEquals("对查询参数做白名单校验，使用预编译语句。",
                FindingFixSuggestion.resolve("XPath 注入检测", "标题", null, null, RULE_NAMES, ai),
                "规则建议无效时回填 AI 的 fix_suggestions");
    }

    @Test
    void aiFixSuggestionChineseAliasAndPlaceholderEntriesAreHandled() {
        assertEquals("升级组件版本",
                FindingFixSuggestion.resolve(null, "标题", null, null, null,
                        "{\"修复建议\": \"升级组件版本\"}"),
                "中文别名「修复建议」同源");
        // AI 条目本身是占位句：仍不算建议
        assertNull(FindingFixSuggestion.resolve("XPath 注入检测", "标题", null, null, RULE_NAMES,
                "{\"fix_suggestions\": [\"查看证据链并修复 Sink\"]}"));
        // 解析失败 / 没有字段：null
        assertNull(FindingFixSuggestion.resolve(null, "标题", null, null, null, "不是 JSON"));
        assertNull(FindingFixSuggestion.resolve(null, "标题", null, null, null,
                "{\"is_vulnerable\": \"存在漏洞！\"}"));
    }

    @Test
    void aiAggregateResultTakesRepresentativePath() {
        String aggregated = "{\"pathResults\": ["
                + "{\"pathId\": 1, \"aiAuditResult\": \"{\\\"fix_suggestions\\\": \\\"路径1的建议\\\"}\"},"
                + "{\"pathId\": 2, \"aiAuditResult\": \"{\\\"is_vulnerable\\\": \\\"存在漏洞！\\\", "
                + "\\\"修复方案\\\": \\\"路径2（代表）的建议\\\"}\"}"
                + "], \"representativePathId\": 2}";
        assertEquals("路径2（代表）的建议",
                FindingFixSuggestion.resolve("XPath 注入检测", "标题", null, null, RULE_NAMES, aggregated),
                "聚合结果取 representativePathId 指向路径的嵌套建议");
    }
}
