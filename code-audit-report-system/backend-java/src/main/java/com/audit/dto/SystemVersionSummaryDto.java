package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class SystemVersionSummaryDto {
    private String version;
    private long totalVulnerabilities;
    private long unfixedVulnerabilities;
    private String lastDiscoveryType;
    private String lastDiscoveryDate;
    private boolean noVulnerabilityRecord;
}
