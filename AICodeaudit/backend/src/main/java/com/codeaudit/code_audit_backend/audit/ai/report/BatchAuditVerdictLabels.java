package com.codeaudit.code_audit_backend.audit.ai.report;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * 批次审计报告明细表的「结论」「判定」两列词表，与 {@code AiAuditAnswerParser} 的结论文案一致：
 * 存在漏洞 / 不是漏洞（含第三方代码豁免）/ 需人工复核 / 还不确定 / 未审计。
 *
 * <p>只统一列值的用词，不动报告结构。判定码认不出来、结论文本也归不了类时保留原文（截断后），
 * 不猜成「不是漏洞」——识别不了的结论不能显示成安全。</p>
 */
final class BatchAuditVerdictLabels {

    static final String VULNERABLE = "存在漏洞";
    static final String NOT_VULNERABLE = "不是漏洞";
    static final String NEEDS_REVIEW = "需人工复核";
    static final String UNCERTAIN = "还不确定";
    static final String UNAUDITED = "未审计";

    /** 与 AiAuditAnswerParser 的结论提示词同源、同序：先复核，再不确定，再否定，最后肯定。 */
    private static final List<String> REVIEW_HINTS = Arrays.asList("需要人工复核", "人工复核", "needs_review", "needs review");
    private static final List<String> UNCERTAIN_HINTS = Arrays.asList(
            "还不确定", "无法确认", "需要更多代码", "需要补充代码", "insufficient context", "uncertain");
    private static final List<String> NEGATIVE_HINTS = Arrays.asList(
            "不是漏洞", "未发现漏洞", "漏洞不成立", "误报", "false positive", "not vulnerable", "no vulnerability");
    private static final List<String> POSITIVE_HINTS = Arrays.asList(
            "存在漏洞", "确认为漏洞", "漏洞成立", "是漏洞", "vulnerable", "true positive");

    private BatchAuditVerdictLabels() {
    }

    /** 「结论」列：模型结论文本 → 词表。空白为「未审计」。 */
    static String conclusionLabel(String conclusion) {
        if (!hasText(conclusion)) {
            return UNAUDITED;
        }
        String lower = conclusion.toLowerCase(Locale.ROOT);
        if (lower.contains("不适用") || lower.contains("代码豁免")) {
            return NOT_VULNERABLE + "（第三方代码豁免）";
        }
        if (containsAny(lower, REVIEW_HINTS)) {
            return NEEDS_REVIEW;
        }
        if (containsAny(lower, UNCERTAIN_HINTS)) {
            return UNCERTAIN;
        }
        if (containsAny(lower, NEGATIVE_HINTS)) {
            return NOT_VULNERABLE;
        }
        if (containsAny(lower, POSITIVE_HINTS)) {
            return VULNERABLE;
        }
        return conclusion.trim();
    }

    /**
     * 「判定」列：聚合判定码 → 词表；没有判定码或码未收录时，按模型结论归类。
     * 结论也归不了类时保留结论原文。
     */
    static String decisionLabel(String decision, String conclusion) {
        if (hasText(decision)) {
            switch (decision.trim().toUpperCase(Locale.ROOT)) {
                case "ANY_PATH_VULNERABLE":
                    return VULNERABLE;
                case "ALL_PATHS_NOT_VULNERABLE":
                    return NOT_VULNERABLE;
                case "PATH_REVIEW_REQUIRED":
                case "NEEDS_REVIEW":
                    return NEEDS_REVIEW;
                case "WAITING_FOR_PATHS":
                    return UNCERTAIN;
                default:
                    break;
            }
        }
        return conclusionLabel(conclusion);
    }

    private static boolean containsAny(String text, List<String> hints) {
        for (String hint : hints) {
            if (text.contains(hint)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }
}
