package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Date;
import java.util.List;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class ReportDto {
    private Long id;
    private String name;
    private String description;
    private String projectName;
    private String projectUrl;
    private String auditor;
    private Date auditDate;
    private String status;
    private List<String> tags;
    private List<String> findings;
    private String summary;
    private String recommendations;
    private String conclusion;
    private String severity;
    private String reportType;
    private String fileUrl;
    private String version;
    private String clientName;
    private Date createdAt;
    private Date updatedAt;
}