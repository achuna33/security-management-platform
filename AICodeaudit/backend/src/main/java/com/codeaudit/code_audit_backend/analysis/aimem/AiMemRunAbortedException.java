package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.common.error.ErrorCode;

/**
 * AI_MEM run 级中止（取消 / 时间预算耗尽 / token 预算耗尽）。
 * code 取值见 {@link ErrorCode} AIMEM 区。
 */
public class AiMemRunAbortedException extends RuntimeException {

    private final ErrorCode errorCode;

    public AiMemRunAbortedException(ErrorCode errorCode, String message) {
        super(message);
        if (errorCode == null) {
            throw new IllegalArgumentException("errorCode is required");
        }
        this.errorCode = errorCode;
    }

    /** @deprecated 使用 {@link #AiMemRunAbortedException(ErrorCode, String)} */
    @Deprecated
    public AiMemRunAbortedException(String code, String message) {
        this(resolve(code), message);
    }

    private static ErrorCode resolve(String code) {
        ErrorCode known = ErrorCode.fromCodeOrNull(code);
        if (known == null) {
            throw new IllegalArgumentException("Unknown AI_MEM error code: " + code);
        }
        return known;
    }

    public ErrorCode getErrorCode() {
        return errorCode;
    }

    /** wire 字符串，兼容旧调用方。 */
    public String getCode() {
        return errorCode.getCode();
    }
}
