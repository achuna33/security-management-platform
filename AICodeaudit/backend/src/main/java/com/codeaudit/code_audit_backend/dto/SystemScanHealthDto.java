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
public class SystemScanHealthDto {
    private Summary summary;
    private PageInfo page;
    @Builder.Default
    private List<Item> items = new ArrayList<>();

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Summary {
        private int totalSystems;
        private int neverScannedSystems;
        private int overdueSystems;
        private int dueSoonSystems;
        private int recentFailedSystems;
        private int runningSystems;
        private int systemsWithOpenFindings;
        private int systemsWithHighOpenFindings;
        private int highAndAboveOpenFindings;
        private int openFindings;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class PageInfo {
        private int page;
        private int size;
        private long total;
        private int totalPages;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Item {
        private Long systemId;
        private String systemName;
        private String systemShortName;
        private String businessLine;
        private Long businessLineId;
        private String systemOwner;
        private String repositoryUrl;
        private int projectCount;
        private String mainLanguage;
        private Long latestProjectId;
        private String latestProjectVersion;
        private Long lastSuccessfulTaskId;
        private String lastSuccessfulScanAt;
        private String lastScanAt;
        private Long lastScanTaskId;
        private String lastScanStatus;
        private String lastScanResult;
        private String lastScanError;
        private Integer lastScanProgressPercent;
        private Integer daysSinceLastScan;
        private boolean neverScanned;
        private boolean scanOverdue;
        private String healthStatus;
        private String healthStatusLabel;
        private int openFindings;
        private int highAndAboveOpenFindings;
        private int oldestOpenFindingAgeDays;
        private int newOpenFindingsInLastScan;
        private int riskScore;
        private SeverityCounts severityCounts;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class SeverityCounts {
        private int critical;
        private int high;
        private int medium;
        private int low;
        private int info;
        private int unknown;
    }
}
