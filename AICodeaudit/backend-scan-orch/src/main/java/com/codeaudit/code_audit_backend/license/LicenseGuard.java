package com.codeaudit.code_audit_backend.license;

import org.springframework.stereotype.Component;

@Component
public class LicenseGuard {

    private final LicenseAccessChecker accessChecker;

    public LicenseGuard(LicenseAccessChecker accessChecker) {
        this.accessChecker = accessChecker;
    }

    public void requireValid() {
        accessChecker.requireValidForBackgroundWork();
    }
}
