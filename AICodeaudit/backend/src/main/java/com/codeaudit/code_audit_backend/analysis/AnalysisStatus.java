package com.codeaudit.code_audit_backend.analysis;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class AnalysisStatus {
    private String analysisRunId;
    private String engine;
    private AnalysisState state;
    private AnalysisCompleteness completeness;
    private int progressPercent;
    private String stage;
    private String message;
    private String requestedEngine;
    private String effectiveEngine;
    private String degradedReason;
    private AnalysisMetrics metrics;
    private java.util.List<AnalysisWarning> warnings;
    private String submittedAt;
    private String startedAt;
    private String completedAt;
    private int queueDepth;
    private int activeCount;
}
