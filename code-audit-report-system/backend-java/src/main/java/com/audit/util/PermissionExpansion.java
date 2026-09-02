package com.audit.util;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Expands selected permission codes with required menu entries and dependency rules.
 */
public final class PermissionExpansion {

    private static final Set<String> VULNERABILITY_LIST_MENU = codes("vulnerabilities");
    private static final Set<String> VULNERABILITY_MY_MENU = codes("vulnerabilities-my");
    private static final Set<String> VULNERABILITY_APPROVAL_MENU = codes("vulnerability-approvals");

    private static final Set<String> VULNERABILITY_MANAGE_ACTIONS = codes(
            ActionPermissions.VULNERABILITIES_CREATE,
            ActionPermissions.VULNERABILITIES_EDIT,
            ActionPermissions.VULNERABILITIES_DELETE,
            ActionPermissions.VULNERABILITIES_IMPORT,
            ActionPermissions.VULNERABILITIES_EXPORT,
            ActionPermissions.VULNERABILITIES_ASSIGN,
            ActionPermissions.VULNERABILITIES_CLOSE,
            ActionPermissions.VULNERABILITIES_IGNORE,
            ActionPermissions.VULNERABILITIES_APPROVE,
            ActionPermissions.VULNERABILITIES_CLOSE_NON_VULNERABILITY);

    private static final Set<String> VULNERABILITY_HANDLE_ACTIONS = codes(
            ActionPermissions.VULNERABILITIES_TRANSITION,
            ActionPermissions.VULNERABILITIES_SUBMIT_FIX);

    private static final Set<String> VULNERABILITY_TAB_VIEW_ACTIONS = codes(
            VulnerabilityDiscoveryTypeAccess.VIEW_ALL,
            VulnerabilityDiscoveryTypeAccess.VIEW_CODE_AUDIT,
            VulnerabilityDiscoveryTypeAccess.VIEW_PENETRATION_TEST,
            VulnerabilityDiscoveryTypeAccess.VIEW_MONITORING,
            VulnerabilityDiscoveryTypeAccess.VIEW_SCAN,
            VulnerabilityDiscoveryTypeAccess.VIEW_SCA,
            VulnerabilityDiscoveryTypeAccess.VIEW_OTHER);

    private PermissionExpansion() {
    }

    public static Set<String> expand(Collection<String> codes) {
        Set<String> expanded = new HashSet<>();
        if (codes != null) {
            for (String code : codes) {
                if (hasText(code)) {
                    expanded.add(code.trim().toLowerCase());
                }
            }
        }
        deriveMenuDependencies(expanded);
        return expanded;
    }

    public static Set<String> autoAddedCodes(Collection<String> original, Collection<String> expanded) {
        Set<String> base = new HashSet<>();
        if (original != null) {
            for (String code : original) {
                if (hasText(code)) {
                    base.add(code.trim().toLowerCase());
                }
            }
        }
        Set<String> result = new HashSet<>(expanded);
        result.removeAll(base);
        return result;
    }

    private static void deriveMenuDependencies(Set<String> codes) {
        boolean hasManageList = containsAny(codes, VULNERABILITY_MANAGE_ACTIONS)
                || containsAny(codes, VULNERABILITY_LIST_MENU)
                || containsAny(codes, VULNERABILITY_TAB_VIEW_ACTIONS);
        boolean hasHandleOnly = containsAny(codes, VULNERABILITY_HANDLE_ACTIONS);
        boolean needsApprovalMenu = codes.contains(ActionPermissions.VULNERABILITIES_APPROVE)
                || codes.contains(ActionPermissions.VULNERABILITIES_IGNORE)
                || containsAny(codes, VULNERABILITY_APPROVAL_MENU);

        if (hasManageList) {
            codes.addAll(VULNERABILITY_LIST_MENU);
        } else if (hasHandleOnly) {
            codes.addAll(VULNERABILITY_MY_MENU);
        }

        if (needsApprovalMenu) {
            codes.addAll(VULNERABILITY_APPROVAL_MENU);
        }

        deriveGenericMenuParents(codes);
    }

    /**
     * Grant parent menu codes for non-vulnerability modules when child actions are selected.
     */
    private static void deriveGenericMenuParents(Set<String> codes) {
        for (String code : new HashSet<>(codes)) {
            String parent = genericParentMenu(code);
            if (parent != null) {
                codes.add(parent);
            }
        }
    }

    private static String genericParentMenu(String code) {
        if (!hasText(code)) {
            return null;
        }
        if (code.startsWith("projects-") && !code.equals("projects")) {
            return "projects";
        }
        if (code.startsWith("systems-") && !code.equals("systems") && !code.equals("systems-list")) {
            return "systems-list";
        }
        if (code.startsWith("host-assets-") && !code.equals("host-assets-list")) {
            return "host-assets-list";
        }
        if (code.startsWith("reports-") && !code.equals("reports")) {
            return "reports";
        }
        if (code.startsWith("users-") && !code.equals("users")) {
            return "users";
        }
        if (code.startsWith("roles-") && !code.equals("roles")) {
            return "roles";
        }
        if (code.equals("users-manage")) {
            return "users";
        }
        if (code.equals("roles-manage")) {
            return "roles";
        }
        if (code.equals("logs-view")) {
            return "logs";
        }
        return null;
    }

    private static boolean containsAny(Set<String> codes, Set<String> candidates) {
        for (String candidate : candidates) {
            if (codes.contains(candidate)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }

    private static Set<String> codes(String... items) {
        return Collections.unmodifiableSet(new HashSet<>(Arrays.asList(items)));
    }
}
