package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.time.LocalDate;

@Data
public class AssignFindingRequest {
    private Long assigneeUserId;
    private LocalDate dueDate;
    private String remark;
}
