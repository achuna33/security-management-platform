package com.codeaudit.code_audit_backend.gate;

public class GateEvaluationException extends RuntimeException {

    private final int httpStatus;

    public GateEvaluationException(int httpStatus, String message) {
        super(message);
        this.httpStatus = httpStatus;
    }

    public int getHttpStatus() {
        return httpStatus;
    }
}
