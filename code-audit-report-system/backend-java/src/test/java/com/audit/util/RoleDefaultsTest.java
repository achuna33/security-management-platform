package com.audit.util;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RoleDefaultsTest {

    @Test
    void developerDefaultsFocusOnAssignedVulnerabilities() {
        Set<String> permissions = RoleDefaults.defaultPermissionCodes(RoleConstants.DEVELOPER);

        assertTrue(permissions.contains("vulnerabilities-my"));
        assertTrue(permissions.contains("tasks"));
        assertFalse(permissions.contains("vulnerabilities"));
        assertFalse(permissions.contains("vulnerability-approvals"));
        assertTrue(permissions.contains("vulnerabilities-transition"));
        assertFalse(permissions.contains("vulnerabilities-edit"));
        assertFalse(permissions.contains("vulnerabilities-close"));
    }

    @Test
    void requirementDefaultsCoverReviewAndAuditTracking() {
        Set<String> permissions = RoleDefaults.defaultPermissionCodes(RoleConstants.USER);

        assertTrue(permissions.contains("requirements"));
        assertTrue(permissions.contains("security-designs"));
        assertTrue(permissions.contains("security-audit-tasks"));
        assertTrue(permissions.contains("projects"));
        assertTrue(permissions.contains("systems-list"));
        assertFalse(permissions.contains("vulnerabilities-import"));
        assertFalse(permissions.contains("users"));
    }

    @Test
    void securityDefaultsCoverGovernanceAndRequirementSecurity() {
        Set<String> permissions = RoleDefaults.defaultPermissionCodes(RoleConstants.PENETRATION_TESTER);

        assertTrue(permissions.contains("vulnerabilities"));
        assertTrue(permissions.contains("vulnerability-approvals"));
        assertTrue(permissions.contains("requirements"));
        assertTrue(permissions.contains("security-designs"));
        assertTrue(permissions.contains("reports"));
        assertTrue(permissions.contains("vulnerabilities-edit"));
        assertTrue(permissions.contains("vulnerabilities-close"));
        assertTrue(permissions.contains("systems-import-create"));
        assertTrue(permissions.contains("host-assets-import-create"));
        assertTrue(permissions.contains("projects-create"));
        assertFalse(permissions.contains("vulnerabilities-delete"));
        assertFalse(permissions.contains("systems-import-overwrite"));
        assertFalse(permissions.contains("host-assets-import-overwrite"));
        assertFalse(permissions.contains("projects-delete"));
    }

    @Test
    void superAdminDefaultsIncludeDestructiveAndPlatformActions() {
        Set<String> permissions = RoleDefaults.defaultPermissionCodes(RoleConstants.SUPER_ADMIN);

        assertTrue(permissions.contains("vulnerabilities-delete"));
        assertTrue(permissions.contains("systems-delete"));
        assertTrue(permissions.contains("systems-import-overwrite"));
        assertTrue(permissions.contains("host-assets-import-overwrite"));
        assertTrue(permissions.contains("projects-delete"));
        assertTrue(permissions.contains("users-manage"));
        assertTrue(permissions.contains("roles-manage"));
    }
}
