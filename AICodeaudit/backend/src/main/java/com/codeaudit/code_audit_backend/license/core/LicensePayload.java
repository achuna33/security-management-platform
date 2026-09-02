package com.codeaudit.code_audit_backend.license.core;

import lombok.Data;

@Data
public class LicensePayload {
    private String licenseId;
    private String customer;
    private String product;
    private String issuedAt;
    private String expiresAt;
}
