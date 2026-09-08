package com.codeaudit.code_audit_backend.analysis.aimem;

/**
 * AI_MEM run 级中止（取消 / 时间预算耗尽 / token 预算耗尽）。
 * code 取值：AI_MEM_CANCELLED / AI_MEM_RUN_TIMEOUT / AI_MEM_TOKEN_BUDGET_EXCEEDED。
 */
public class AiMemRunAbortedException extends RuntimeException {

    public static final String CODE_CANCELLED = "AI_MEM_CANCELLED";
    public static final String CODE_RUN_TIMEOUT = "AI_MEM_RUN_TIMEOUT";
    public static final String CODE_TOKEN_BUDGET = "AI_MEM_TOKEN_BUDGET_EXCEEDED";

    private final String code;

    public AiMemRunAbortedException(String code, String message) {
        super(message);
        this.code = code;
    }

    public String getCode() {
        return code;
    }
}
