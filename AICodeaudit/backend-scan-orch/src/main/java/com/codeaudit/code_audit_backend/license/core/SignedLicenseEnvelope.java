package com.codeaudit.code_audit_backend.license.core;

import lombok.Data;

@Data
public class SignedLicenseEnvelope {
    public static final int VERSION = 1;

    private int version;
    private String payload;
    private String signature;
}
