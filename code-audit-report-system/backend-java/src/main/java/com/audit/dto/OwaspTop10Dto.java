package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Date;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class OwaspTop10Dto {
    private Long id;
    private String category;
    private String name;
    private String description;
    private String severity;
    private String remediation;
    private String attackExample;
    private Date createdAt;
    private Date updatedAt;
}