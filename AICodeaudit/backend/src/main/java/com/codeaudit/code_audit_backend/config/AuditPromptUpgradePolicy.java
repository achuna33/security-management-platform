package com.codeaudit.code_audit_backend.config;

import org.springframework.util.StringUtils;

/**
 * 判定落库 {@code Audit_prompt} 是否应升级为当前 {@link AuditPromptDefaults#DEFAULT_TEMPLATE}。
 */
final class AuditPromptUpgradePolicy {

    private AuditPromptUpgradePolicy() {
    }

    static boolean shouldUpgrade(String value) {
        if (!StringUtils.hasText(value)) {
            return false;
        }
        String trimmed = value.trim();
        if (trimmed.contains(AuditPromptDefaults.REFLECTION_AND_SUPPLEMENT_FIRST_MARKER)) {
            return !trimmed.contains("先问：是否需要更多方法代码")
                    || !trimmed.contains("mapper XML")
                    || !trimmed.contains("类 FQN")
                    || !trimmed.contains(AuditPromptDefaults.TYPE_SEMANTIC_ALIGN_MARKER)
                    || !trimmed.contains(AuditPromptDefaults.TYPE_SEMANTIC_ALIGN_PHRASE)
                    || !trimmed.contains(AuditPromptDefaults.EXPLOITATION_GUIDE_MARKER);
        }
        if (trimmed.contains(AuditPromptDefaults.STRICT_JSON_CONTRACT_MARKER)) {
            return true;
        }
        if (trimmed.contains(AuditPromptDefaults.EVIDENCE_AWARE_MARKER)
                && (trimmed.contains(AuditPromptDefaults.JSON_PREFERRED_MARKER)
                || trimmed.contains(AuditPromptDefaults.JSON_AFTER_THINKING_MARKER)
                || trimmed.contains(AuditPromptDefaults.BINARY_CONCLUSION_MARKER))) {
            return true;
        }
        if (trimmed.contains(AuditPromptDefaults.EVIDENCE_AWARE_MARKER)) {
            return false;
        }
        if (trimmed.contains(AuditPromptDefaults.TAINT_TRIAD_MARKER)) {
            return trimmed.contains("证据不足时默认不是漏洞")
                    || trimmed.contains("证据不足、无法核对某一条件时")
                    || trimmed.contains("任一条件不成立或证据不足");
        }
        if (trimmed.contains(AuditPromptDefaults.LEGACY_JSON_ONLY_MARKER)) {
            return true;
        }
        if (trimmed.contains(AuditPromptDefaults.BINARY_CONCLUSION_MARKER)
                || trimmed.contains(AuditPromptDefaults.JSON_PREFERRED_MARKER)
                || trimmed.contains(AuditPromptDefaults.JSON_AFTER_THINKING_MARKER)) {
            return true;
        }
        return trimmed.contains("仅当已阅读 Sink") && trimmed.contains("还不确定");
    }
}
