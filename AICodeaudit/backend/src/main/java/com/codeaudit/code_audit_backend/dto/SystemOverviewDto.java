package com.codeaudit.code_audit_backend.dto;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.ArrayList;
import java.util.List;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class SystemOverviewDto {
    private SystemInfo system;
    private int selectedYear;
    private Kpi kpi;
    private AiSummary ai;
    @Builder.Default
    private List<CountItem> findingsByStatus = new ArrayList<>();
    @Builder.Default
    private List<CountItem> findingsBySeverity = new ArrayList<>();
    @Builder.Default
    private List<CountItem> findingsByKind = new ArrayList<>();
    @Builder.Default
    private List<MonthlyTrend> monthlyTrend = new ArrayList<>();
    @Builder.Default
    private List<RecentFinding> recentFindings = new ArrayList<>();
    @Builder.Default
    private List<ProjectVersionSummary> projects = new ArrayList<>();
    @Builder.Default
    private List<RecentScan> recentScans = new ArrayList<>();

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class SystemInfo {
        private Long id;
        private String systemName;
        private String systemShortName;
        private String businessLine;
        private Long businessLineId;
        private String systemOwner;
        private String repositoryUrl;
        private Boolean internetFacing;
        private String createTime;
        private String updateTime;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Kpi {
        /** 待处理台账（open） */
        private int openCount;
        /** 已确认漏洞 */
        private int confirmedCount;
        /** 高危及以上（活跃：open+confirmed） */
        private int highAndAboveCount;
        /** 已修复 */
        private int fixedCount;
        /** 台账总数 */
        private int totalFindings;
        /** 项目/版本数 */
        private int projectCount;
        /** 最近扫描时间 */
        private String lastScanAt;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class AiSummary {
        private int auditedCount;
        private int pendingCount;
        private int totalEligible;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class CountItem {
        private String name;
        private String key;
        private long value;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class MonthlyTrend {
        private String month;
        private int monthIndex;
        private long newFindings;
        private long confirmed;
        private long fixed;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class RecentFinding {
        private Long id;
        private Long projectId;
        private String projectName;
        private String projectVersion;
        private String kind;
        private String status;
        private String severity;
        private String title;
        private String vulnNo;
        private String firstSeenAt;
        private Boolean aiAudited;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class ProjectVersionSummary {
        private Long projectId;
        private String name;
        private String version;
        private String language;
        private String status;
        private boolean configCompleted;
        private boolean auditCompleted;
        private int totalFindings;
        private int openCount;
        private int confirmedCount;
        private int highAndAboveCount;
        private String lastScanAt;
        private Long lastTaskId;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class RecentScan {
        private Long taskId;
        private Long projectId;
        private String projectName;
        private String projectVersion;
        private String taskName;
        private String status;
        private String scanType;
        private String engine;
        private String revision;
        private String startTime;
        private String endTime;
        private Integer progressPercent;
    }
}
