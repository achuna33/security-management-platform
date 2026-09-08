package com.codeaudit.code_audit_backend.license;

public enum LicenseInvalidReason {
    NOT_INSTALLED,
    EXPIRED,
    INVALID_SIGNATURE,
    MALFORMED,
    WRONG_PRODUCT,
    CLOCK_ROLLBACK,
    CONTENT_TAMPERED,
    REVOKED
}
