package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * 按时间段统计：新增漏洞与新增需求评审
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class PeriodStatisticsDto {
    private DateRangeDTO dateRange;
    private long vulnerabilityCount;
    private long requirementCount;
    private List<PeriodVulnerabilityItemDto> vulnerabilities;
    private List<PeriodRequirementItemDto> requirements;
}
