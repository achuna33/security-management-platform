package com.codeaudit.code_audit_backend.analysis.worker;

/**
 * PHP worker-v1 HTTP 失败（统一错误契约解析产物）。
 * errorCode 为 contracts/worker-v1/schema/error.schema.json 枚举的 wire 串。
 */
public class PhpWorkerRemoteException extends RuntimeException {

    private final String errorCode;
    private final boolean retryable;

    public PhpWorkerRemoteException(String errorCode, String message, boolean retryable) {
        super(message);
        this.errorCode = errorCode;
        this.retryable = retryable;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public boolean isRetryable() {
        return retryable;
    }
}
