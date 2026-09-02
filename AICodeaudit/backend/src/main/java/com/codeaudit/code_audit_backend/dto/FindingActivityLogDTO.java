package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.time.LocalDateTime;

@Data
public class FindingActivityLogDTO {
    private Long id;
    private Long findingId;
    private String action;
    private String beforeJson;
    private String afterJson;
    private String operatorUsername;
    private Long auditTaskId;
    private LocalDateTime createdAt;
}
