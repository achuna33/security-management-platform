package com.codeaudit.code_audit_backend.scan;

/**
 * 扫描任务被用户或系统取消。
 */
public class ScanCancelledException extends RuntimeException {

    public ScanCancelledException(String message) {
        super(message);
    }
}
