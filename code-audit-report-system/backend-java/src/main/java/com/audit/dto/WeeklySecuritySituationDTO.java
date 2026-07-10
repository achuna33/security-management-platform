package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * 上周安全态势DTO - 返回上周安全态势的综合信息
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class WeeklySecuritySituationDTO {
    /**
     * 审计类型 - 渗透测试或代码审计
     */
    private String auditType;
    
    /**
     * 日期范围 - 上周一至周五
     */
    private DateRangeDTO dateRange;
    
    /**
     * 发现的漏洞列表
     */
    private List<VulnerabilityDTO> vulnerabilities;
    
    /**
     * 未发现漏洞的系统列表
     */
    private List<SystemNoVulnerabilityDTO> systemsWithNoVulnerabilities;
    
    /**
     * 总漏洞数
     */
    private Integer totalVulnerabilities;
    
    /**
     * 受影响系统数
     */
    private Integer affectedSystems;
    
    /**
     * 无漏洞系统数
     */
    private Integer systemsWithNoVulnerabilitiesCount;
}
