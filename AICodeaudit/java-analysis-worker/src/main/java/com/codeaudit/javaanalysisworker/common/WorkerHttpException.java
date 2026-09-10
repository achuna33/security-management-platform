package com.codeaudit.javaanalysisworker.common;

/**
 * 携带 worker 错误码的业务异常（advice 统一转标准失败体）。
 */
public class WorkerHttpException extends RuntimeException {

    private final WorkerErrorCode code;

    public WorkerHttpException(WorkerErrorCode code, String message) {
        super(message != null && !message.trim().isEmpty() ? message : code.getDefaultMessage());
        this.code = code;
    }

    public WorkerErrorCode getCode() {
        return code;
    }
}
