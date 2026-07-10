package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class SystemCompareItemDto {
    private Long id;
    private String systemName;
    private String systemAbbreviation;
    private String businessLine;
    private long activeVulnerabilities;
    private long overdueVulnerabilities;
    private double slaComplianceRate;
    private long pendingRequirements;
}
