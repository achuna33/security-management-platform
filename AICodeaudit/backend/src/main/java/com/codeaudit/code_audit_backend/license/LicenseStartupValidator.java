package com.codeaudit.code_audit_backend.license;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

@Component
public class LicenseStartupValidator implements ApplicationRunner {

    private final LicenseService licenseService;

    public LicenseStartupValidator(LicenseService licenseService) {
        this.licenseService = licenseService;
    }

    @Override
    public void run(ApplicationArguments args) {
        licenseService.loadAndValidateFromDatabase();
    }
}
