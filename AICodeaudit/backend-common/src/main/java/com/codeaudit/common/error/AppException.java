package com.codeaudit.common.error;

/**
 * 业务异常基类：必带 {@link ErrorCode}。
 * <p>
 * HTTP status / retryable 默认取自错误码；message 可覆盖默认文案（出口仍会脱敏）。
 */
public class AppException extends RuntimeException {

    private final ErrorCode errorCode;
    private final Object details;

    public AppException(ErrorCode errorCode) {
        this(errorCode, errorCode != null ? errorCode.getDefaultMessage() : null, null, null);
    }

    public AppException(ErrorCode errorCode, String message) {
        this(errorCode, message, null, null);
    }

    public AppException(ErrorCode errorCode, String message, Object details) {
        this(errorCode, message, details, null);
    }

    public AppException(ErrorCode errorCode, String message, Object details, Throwable cause) {
        super(resolveMessage(errorCode, message), cause);
        if (errorCode == null) {
            throw new IllegalArgumentException("errorCode is required");
        }
        this.errorCode = errorCode;
        this.details = details;
    }

    private static String resolveMessage(ErrorCode errorCode, String message) {
        if (message != null && !message.trim().isEmpty()) {
            return message;
        }
        return errorCode != null ? errorCode.getDefaultMessage() : "服务器内部错误";
    }

    public ErrorCode getErrorCode() {
        return errorCode;
    }

    public Object getDetails() {
        return details;
    }

    public int getHttpStatus() {
        return errorCode.getHttpStatus();
    }

    public boolean isRetryable() {
        return errorCode.isRetryable();
    }
}
