package com.audit.dto;

import com.audit.model.System;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class SystemOverviewDto {
    private System system;
    private Long projectId;
    private int selectedYear;
    private SystemOverviewKpiDto kpi;
    private List<CountItemDto> vulnerabilityByStatus;
    private List<CountItemDto> vulnerabilityBySeverity;
    private List<SystemTrendDTO> monthlyTrend;
    private VulnerabilityComplianceDto compliance;
    private List<PeriodVulnerabilityItemDto> recentVulnerabilities;
    private List<CountItemDto> requirementByStatus;
    private List<PeriodRequirementItemDto> requirements;
    private List<SystemVersionSummaryDto> versions;
}
