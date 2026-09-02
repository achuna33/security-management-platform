package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class SlaPolicyDto {
    private Long id;
    private String severity;
    private Integer fixDays;
    private Boolean enabled;
}
