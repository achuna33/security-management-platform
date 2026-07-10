package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Date;
import java.util.List;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class SecurityAuditTaskDto {
    private Long id;
    private Long requirementId;
    private String requirementName;
    private Long projectId;
    private String projectName;
    private Long systemId;
    private String systemName;
    private String title;
    private String description;
    private List<Long> selectedDesignIds;
    private String selectedDesignNames;
    private String status;
    private Long assigneeId;
    private String assigneeName;
    private Long createdById;
    private String createdByName;
    private String resultNotes;
    private Date createdAt;
    private Date updatedAt;
}
