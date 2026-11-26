package com.codeaudit.code_audit_backend.export.report;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;

/**
 * 漏洞报告的 AI 状态分档——报告里「有完整详情」与「仅调用链路」两类的划分依据。
 *
 * <p>判定与现有两处口径对齐：确认与否取 {@link AiAuditAnswerParser#conclusionPolarity}
 * （同 VulnerabilityServiceImpl.isConfirmed）；代码豁免归入已否决，与前端
 * classifyAiConclusion（utils/defectFilters.ts）一致。</p>
 */
public enum ReportAiState {
    CONFIRMED("AI 已确认"),
    NEEDS_REVIEW("待人工复核"),
    UNAUDITED("未经 AI 审计"),
    REJECTED("AI 已否决");

    private final String label;

    ReportAiState(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }

    /** 是否输出完整详情（AI 分析、代码证据、复现步骤）；其余状态只输出调用链路清单。 */
    public boolean hasDetail() {
        return this == CONFIRMED || this == NEEDS_REVIEW;
    }

    /**
     * 由漏洞行的 AI 结论与 AI 审计结果判定状态。
     * 结论与结果皆空 = 未经 AI 审计；结论为终局肯定 = AI 已确认；
     * 终局否定或代码豁免 = AI 已否决；其余（需要人工复核、无法解析）= 待人工复核。
     */
    public static ReportAiState of(String aiAuditConclusion, String aiAuditResult) {
        boolean hasConclusion = hasText(aiAuditConclusion);
        if (!hasConclusion && !hasText(aiAuditResult)) {
            return UNAUDITED;
        }
        if (hasConclusion) {
            AiAuditAnswerParser.ConclusionPolarity polarity =
                    AiAuditAnswerParser.conclusionPolarity(aiAuditConclusion);
            if (polarity == AiAuditAnswerParser.ConclusionPolarity.POSITIVE) {
                return CONFIRMED;
            }
            if (polarity == AiAuditAnswerParser.ConclusionPolarity.NEGATIVE || isExempt(aiAuditConclusion)) {
                return REJECTED;
            }
        }
        return NEEDS_REVIEW;
    }

    /** 解析请求里的状态名；空白返回 null，未知值抛 IllegalArgumentException。 */
    public static ReportAiState parse(String value) {
        if (!hasText(value)) {
            return null;
        }
        String normalized = value.trim().toUpperCase(java.util.Locale.ROOT);
        for (ReportAiState state : values()) {
            if (state.name().equals(normalized)) {
                return state;
            }
        }
        throw new IllegalArgumentException("不支持的 AI 状态: " + value.trim());
    }

    private static boolean isExempt(String conclusion) {
        return conclusion.contains("不适用") || conclusion.contains("代码豁免");
    }

    private static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }
}
