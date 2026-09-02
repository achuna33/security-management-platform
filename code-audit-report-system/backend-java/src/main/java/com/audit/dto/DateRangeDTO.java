package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * 日期范围DTO - 用于表示一段时间范围
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class DateRangeDTO {
    /**
     * 开始日期
     */
    private String start;
    
    /**
     * 结束日期
     */
    private String end;
}
