package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class VulnTagDto {
    private Long id;
    private String name;
    private String color;
    private String description;
    private Integer sortOrder;
    private Boolean enabled;
    private long usageCount;
}
