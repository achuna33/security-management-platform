package com.codeaudit.code_audit_backend.license;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LicenseBypassRegistryTest {

    @Test
    void allowsBootstrapEndpoints() {
        assertTrue(LicenseBypassRegistry.isAllowedWithoutLicense("GET", "/api/license/status"));
        assertTrue(LicenseBypassRegistry.isAllowedWithoutLicense("POST", "/api/license/upload"));
        assertTrue(LicenseBypassRegistry.isAllowedWithoutLicense("GET", "/api/system/ui-config"));
        assertTrue(LicenseBypassRegistry.isAllowedWithoutLicense("GET", "/api/system/ui-icon"));
        assertTrue(LicenseBypassRegistry.isAllowedWithoutLicense("POST", "/api/auth/login"));
        assertTrue(LicenseBypassRegistry.isAllowedWithoutLicense("OPTIONS", "/api/projects"));
    }

    @Test
    void blocksProtectedEndpoints() {
        assertFalse(LicenseBypassRegistry.isAllowedWithoutLicense("GET", "/api/projects"));
        assertFalse(LicenseBypassRegistry.isAllowedWithoutLicense("POST", "/api/audit-tasks"));
    }
}
