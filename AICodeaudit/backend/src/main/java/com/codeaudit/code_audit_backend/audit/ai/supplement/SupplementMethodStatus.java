package com.codeaudit.code_audit_backend.audit.ai.supplement;

/**
 * 单条补码请求的解析结果状态（旁路 API / 新路径使用）。
 */
public enum SupplementMethodStatus {
    /** 已取到方法体 */
    FOUND,
    /** 证据闭包/归档中找不到实现 */
    MISSING,
    /** 多个候选，拒绝猜测 */
    AMBIGUOUS,
    /** 明确不在当前 finding 证据闭包内 */
    OUT_OF_CLOSURE,
    /** 本会话已补发过，跳过 */
    ALREADY_SENT,
    /** 请求格式无效（空签名等） */
    INVALID
}
