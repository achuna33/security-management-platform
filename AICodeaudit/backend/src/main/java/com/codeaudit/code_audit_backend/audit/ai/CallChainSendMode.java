package com.codeaudit.code_audit_backend.audit.ai;

/**
 * 调用栈代码发送策略。
 * <ul>
 *   <li>{@link #FULL_ONCE}：一次性发送整条调用栈（含预算裁剪后的代码）</li>
 *   <li>{@link #SEGMENTED}：先发关键帧，再按批补发中间帧，避免超上下文</li>
 * </ul>
 */
public enum CallChainSendMode {
    FULL_ONCE,
    SEGMENTED;

    public static CallChainSendMode fromConfig(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        String n = raw.trim().toLowerCase();
        if ("full".equals(n) || "full_once".equals(n) || "once".equals(n)) {
            return FULL_ONCE;
        }
        if ("segmented".equals(n) || "segment".equals(n) || "poll".equals(n)) {
            return SEGMENTED;
        }
        return null;
    }
}
