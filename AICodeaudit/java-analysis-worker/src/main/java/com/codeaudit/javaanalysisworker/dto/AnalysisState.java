package com.codeaudit.javaanalysisworker.dto;

public enum AnalysisState {
    QUEUED,
    RUNNING,
    COMPLETED,
    FAILED,
    CANCELLED,
    TIMEOUT
}
