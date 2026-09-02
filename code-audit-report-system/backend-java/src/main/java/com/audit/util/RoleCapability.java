package com.audit.util;

/**
 * Business capability baseline attached to a role.
 * Menu permissions are separate; this drives hard-coded operational checks.
 */
public final class RoleCapability {

    public static final String ADMIN = "admin";
    public static final String AUDITOR = "auditor";
    public static final String DEVELOPER = "developer";
    public static final String USER = "user";

    private RoleCapability() {
    }

    public static boolean isValid(String capability) {
        return ADMIN.equals(capability)
                || AUDITOR.equals(capability)
                || DEVELOPER.equals(capability)
                || USER.equals(capability);
    }

    public static boolean isValidForCustomRole(String capability) {
        return AUDITOR.equals(capability)
                || DEVELOPER.equals(capability)
                || USER.equals(capability);
    }

    public static boolean isAdminOrAuditor(String capability) {
        return ADMIN.equals(capability) || AUDITOR.equals(capability);
    }

    public static boolean isDeveloper(String capability) {
        return DEVELOPER.equals(capability);
    }

    /** Template role code used for default menu permissions. */
    public static String templateRoleCode(String capability) {
        if (ADMIN.equals(capability)) {
            return RoleConstants.SUPER_ADMIN;
        }
        if (AUDITOR.equals(capability)) {
            return RoleConstants.CODE_AUDITOR;
        }
        if (DEVELOPER.equals(capability)) {
            return RoleConstants.DEVELOPER;
        }
        return RoleConstants.USER;
    }

    public static String forBuiltinRole(String roleCode) {
        if (RoleConstants.SUPER_ADMIN.equalsIgnoreCase(roleCode)) {
            return ADMIN;
        }
        if (RoleConstants.CODE_AUDITOR.equalsIgnoreCase(roleCode)
                || RoleConstants.PENETRATION_TESTER.equalsIgnoreCase(roleCode)) {
            return AUDITOR;
        }
        if (RoleConstants.DEVELOPER.equalsIgnoreCase(roleCode)) {
            return DEVELOPER;
        }
        return USER;
    }
}
