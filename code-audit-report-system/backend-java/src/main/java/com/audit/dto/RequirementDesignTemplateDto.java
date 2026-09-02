package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Date;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class RequirementDesignTemplateDto {
    private Long id;
    private String category;
    private String subCategory;
    private String details;
    private String projectType;
    private String accessType;
    private String clientType;
    private String applicationFunction;
    private String securityLevel;
    private String securityDesign;
    private Date createdAt;
    private Date updatedAt;
}