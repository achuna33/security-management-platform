package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class SystemOverviewKpiDto {
    private long activeVulnerabilities;
    private long overdueVulnerabilities;
    private double slaComplianceRate;
    private long pendingRequirements;
    private int versionCount;
    private String lastAuditDate;
}
