package com.audit.passwordaudit.dto;

import lombok.Data;

import java.util.Date;

@Data
public class PasswordAuditTaskDto {
    private Long id;
    private String taskName;
    private String mode;
    private String algorithm;
    private String salt;
    private String saltMode;
    private String dictionaryName;
    private String targetFileName;
    private Long projectId;
    private String projectName;
    private Long systemId;
    private String systemName;
    private Long securityAuditTaskId;
    private String status;
    private Long totalCount;
    private Long processedCount;
    private Long hitCount;
    private Double progressPercent;
    private Integer workers;
    private String authorizationNote;
    private String errorMessage;
    private Long createdById;
    private String createdByName;
    private Date startedAt;
    private Date completedAt;
    private Date createdAt;
    private Date updatedAt;
}
