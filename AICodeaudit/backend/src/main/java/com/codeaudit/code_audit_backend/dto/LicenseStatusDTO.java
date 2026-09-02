package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class LicenseStatusDTO {
    private boolean valid;
    private String reason;
    private String message;
    private String customer;
    private String licenseId;
    private String expiresAt;
    private Long daysRemaining;
}
