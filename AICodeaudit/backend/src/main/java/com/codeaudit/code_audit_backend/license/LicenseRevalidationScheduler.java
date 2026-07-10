package com.codeaudit.code_audit_backend.license;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
public class LicenseRevalidationScheduler {

    private final LicenseService licenseService;
    private final LicenseEnforcementPolicy enforcementPolicy;

    public LicenseRevalidationScheduler(LicenseService licenseService, LicenseEnforcementPolicy enforcementPolicy) {
        this.licenseService = licenseService;
        this.enforcementPolicy = enforcementPolicy;
    }

    @Scheduled(fixedDelayString = "${license.revalidate-interval-ms:300000}")
    public void revalidate() {
        if (!enforcementPolicy.isEnforcementActive()) {
            return;
        }
        licenseService.revalidateCurrent();
    }
}
