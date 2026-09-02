package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.Map;

@Data
public class OpsMetricsResponse {

    private DetectionMetrics detection;
    private TriageMetrics triage;
    private AiMetrics ai;
    private ScanMetrics scan;
    private SlaMetrics sla;

    @Data
    public static class SlaMetrics {
        private int overdue;
        private int dueWithin7Days;
    }

    @Data
    public static class DetectionMetrics {
        private int totalFindings;
        private int sast;
        private int sca;
        private int critical;
        private int high;
        private int medium;
        private int low;
        private Map<String, Integer> bySeverity;
    }

    @Data
    public static class TriageMetrics {
        private int open;
        private int confirmed;
        private int falsePositive;
        private int riskAccepted;
        private int ignored;
        private int fixed;
        private int pendingAutoClose;
    }

    @Data
    public static class AiMetrics {
        private int audited;
        private int pending;
        private int suggestionAccepted;
        private int suggestionPending;
    }

    @Data
    public static class ScanMetrics {
        private Long lastTaskId;
        private String engine;
        private String lastScanAt;
        private DiffSummary diffFromPrevious;
    }

    @Data
    public static class DiffSummary {
        private int added;
        private int fixed;
        private int regressed;
    }
}
