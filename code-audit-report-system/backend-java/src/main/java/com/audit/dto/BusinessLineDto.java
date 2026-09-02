package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class BusinessLineDto {
    private Long id;
    private String name;
    private String type;
    private String typeLabel;
    private Long parentId;
    private String parentName;
    private String description;
    private Integer sortOrder;
    private Boolean enabled;
    private long systemCount;
}
