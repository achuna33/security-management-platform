package com.codeaudit.code_audit_backend.security;

import java.util.Locale;

public final class RbacRoleCodes {

    private RbacRoleCodes() {
    }

    public static String fromUserRoleName(String roleName) {
        if (roleName == null || roleName.trim().isEmpty()) {
            return "USER";
        }
        String normalized = roleName.trim().toLowerCase(Locale.ROOT);
        if ("super_admin".equals(normalized)) {
            return "SUPER_ADMIN";
        }
        if ("admin".equals(normalized)) {
            return "ADMIN";
        }
        return "USER";
    }

    public static String normalizeRoleCode(String roleCode) {
        if (roleCode == null || roleCode.trim().isEmpty()) {
            return "USER";
        }
        return roleCode.trim().toUpperCase(Locale.ROOT);
    }
}
