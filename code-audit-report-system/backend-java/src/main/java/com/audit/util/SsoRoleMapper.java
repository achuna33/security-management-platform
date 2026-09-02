package com.audit.util;

import org.springframework.util.StringUtils;

/**
 * Maps AICodeaudit host roles to vuln-ops subsystem roles.
 */
public final class SsoRoleMapper {

    private SsoRoleMapper() {
    }

    public static String mapHostRole(String hostRole) {
        if (!StringUtils.hasText(hostRole)) {
            return RoleConstants.USER;
        }
        String normalized = hostRole.trim().toLowerCase();
        switch (normalized) {
            case "super_admin":
                return RoleConstants.SUPER_ADMIN;
            case "admin":
                return RoleConstants.CODE_AUDITOR;
            case "code_auditor":
                return RoleConstants.CODE_AUDITOR;
            case "penetration_tester":
                return RoleConstants.PENETRATION_TESTER;
            case "developer":
                return RoleConstants.DEVELOPER;
            default:
                return RoleConstants.USER;
        }
    }
}
