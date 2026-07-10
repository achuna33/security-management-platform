package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * 系统漏洞分布数据DTO - 用于饼图展示
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class SystemDistributionDTO {
    private String name;    // 系统名称
    private Long value;     // 漏洞数量
}
