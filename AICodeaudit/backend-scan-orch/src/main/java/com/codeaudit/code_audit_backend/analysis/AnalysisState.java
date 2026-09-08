package com.codeaudit.code_audit_backend.analysis;

public enum AnalysisState {
    QUEUED,
    RUNNING,
    COMPLETED,
    FAILED,
    CANCELLED,
    TIMEOUT
}
