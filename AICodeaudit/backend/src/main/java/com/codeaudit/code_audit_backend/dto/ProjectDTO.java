package com.codeaudit.code_audit_backend.dto;

import lombok.Data;
import java.time.LocalDateTime;

@Data
public class ProjectDTO {
    private Long id;
    private String name;
    private Long systemId;
    private String version;
    private String description;
    private String language;
    private String detectionMethod;
    private Boolean configCompleted;
    private Boolean auditCompleted;
    private Boolean hasUnfixedVulnerabilities;
    private String status;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}