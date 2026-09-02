package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;
import java.util.Map;

/**
 * 仪表盘综合数据DTO - 返回仪表盘所需的所有统计数据
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class DashboardDTO {
    /**
     * 系统漏洞分布数据 - 饼图
     */
    private List<SystemDistributionDTO> systemDistribution;
    
    /**
     * 月度漏洞趋势数据 - 柱状图
     */
    private List<MonthlyTrendDTO> monthlyTrend;
    
    /**
     * 各系统月度趋势数据 - 折线图
     */
    private List<SystemTrendDTO> systemTrend;
    
    /**
     * 系统列表
     */
    private List<String> systems;
    
    /**
     * 可选年份列表
     */
    private List<Integer> availableYears;
    
    /**
     * 当前选中的年份
     */
    private Integer selectedYear;

    /**
     * 当年未认领漏洞数（所属系统为空，或历史误写入的 IP）
     */
    private long unclaimedCount;
}
