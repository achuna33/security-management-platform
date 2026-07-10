package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * 月度漏洞趋势数据DTO - 用于柱状图展示
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class MonthlyTrendDTO {
    private String month;   // 月份名称（如：一月、二月...）
    private Long count;     // 漏洞数量
}
