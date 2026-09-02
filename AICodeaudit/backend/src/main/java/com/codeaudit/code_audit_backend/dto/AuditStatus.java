package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class AuditStatus {
    private int total;
    private int audited;
    private int pending;
    private int falsePositive;
    private int confirmed;
}
