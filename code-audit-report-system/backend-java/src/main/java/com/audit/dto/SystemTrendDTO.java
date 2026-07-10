package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Map;

/**
 * 系统漏洞趋势数据DTO - 用于折线图展示各系统月度趋势
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class SystemTrendDTO {
    private String month;                    // 月份名称（如：一月、二月...）
    private Map<String, Long> systemCounts;  // 各系统漏洞数量 {系统A: 10, 系统B: 15, ...}
}
