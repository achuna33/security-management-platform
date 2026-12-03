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
    /** 处置策略（结果体验重做）：随指标下发，前端据此做风险接受到期日的默认值等 */
    private Policy policy;
    /** 处置进度（TODO-240）：回答「当天处理不完，还要多久」；任一项取不到为 null，不补 0。 */
    private Progress progress;

    @Data
    public static class Policy {
        /** 风险接受默认天数（finding.risk-acceptance-default-days，默认 90）；只是前端默认值，后端不代填到期时间 */
        private int riskAcceptanceDefaultDays;
        /** AI 审计完成后是否自动应用建议状态（finding.ai-auto-apply-suggestion） */
        private boolean aiAutoApplySuggestion;
    }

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

    /**
     * 处置进度（TODO-240 结果体验 v2，与前端 FindingProgress 同名同义）。
     * pending = 「待你处理」八个分组之和；handledToday / dailyAverage7d = 当天（近 7 天）
     * 第一次拿到人工结论的条数；daysRemaining = 按日均速度清完待处理还要的天数；
     * firstConclusionMedianHours = 首次出现 → 第一条人工结论的时延中位数（小时）。
     */
    @Data
    public static class Progress {
        private Long pending;
        private Long handledToday;
        private Double dailyAverage7d;
        private Double daysRemaining;
        private Integer overdue;
        private Double firstConclusionMedianHours;
        private Long firstConclusionSamples;
    }
}
