package com.codeaudit.javaanalysisworker.analysis;

public class AnalysisCancelledException extends RuntimeException {

    public AnalysisCancelledException() {
        super("analysis cancelled");
    }
}
