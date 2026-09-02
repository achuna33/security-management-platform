package com.codeaudit.code_audit_backend.scan;

public class ScanResourceBusyException extends RuntimeException {

    public ScanResourceBusyException(String message) {
        super(message);
    }

    public ScanResourceBusyException(String message, Throwable cause) {
        super(message, cause);
    }
}
