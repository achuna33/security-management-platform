package com.audit.util;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PermissionExpansionTest {

    @Test
    void manageActionAddsVulnerabilityListMenu() {
        Set<String> expanded = PermissionExpansion.expand(
                Collections.singleton(ActionPermissions.VULNERABILITIES_EDIT));
        assertTrue(expanded.contains("vulnerabilities"));
        assertFalse(expanded.contains("vulnerabilities-my"));
    }

    @Test
    void handleActionsAddMyVulnerabilitiesMenuOnly() {
        Set<String> expanded = PermissionExpansion.expand(codes(
                ActionPermissions.VULNERABILITIES_TRANSITION,
                ActionPermissions.VULNERABILITIES_SUBMIT_FIX));
        assertTrue(expanded.contains("vulnerabilities-my"));
        assertFalse(expanded.contains("vulnerabilities"));
    }

    @Test
    void approveActionAddsApprovalMenu() {
        Set<String> expanded = PermissionExpansion.expand(
                Collections.singleton(ActionPermissions.VULNERABILITIES_APPROVE));
        assertTrue(expanded.contains("vulnerability-approvals"));
        assertTrue(expanded.contains("vulnerabilities"));
    }

    @Test
    void tabViewPermissionAddsVulnerabilityListMenu() {
        Set<String> expanded = PermissionExpansion.expand(
                Collections.singleton(VulnerabilityDiscoveryTypeAccess.VIEW_SCAN));
        assertTrue(expanded.contains("vulnerabilities"));
        assertTrue(expanded.contains(VulnerabilityDiscoveryTypeAccess.VIEW_SCAN));
    }

    @Test
    void projectCreateAddsProjectsMenu() {
        Set<String> expanded = PermissionExpansion.expand(
                Collections.singleton(ActionPermissions.PROJECTS_CREATE));
        assertTrue(expanded.contains("projects"));
    }

    private static Set<String> codes(String... items) {
        return new HashSet<>(Arrays.asList(items));
    }
}
