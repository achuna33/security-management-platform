package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class SystemCompareDto {
    private int selectedYear;
    private List<SystemCompareItemDto> systems;
    private List<SystemTrendDTO> monthlyTrend;
}
