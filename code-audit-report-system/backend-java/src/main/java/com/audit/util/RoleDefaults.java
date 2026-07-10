package com.audit.util;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 各角色默认菜单权限（permission.code）。
 */
public final class RoleDefaults {

    private RoleDefaults() {
    }

    public static final Map<String, String> ROLE_NAMES;
    public static final Map<String, String> ROLE_DESCRIPTIONS;

    private static final Map<String, Set<String>> DEFAULT_PERMISSION_CODES = new HashMap<>();

    static {
        ROLE_NAMES = new HashMap<>();
        ROLE_NAMES.put(RoleConstants.SUPER_ADMIN, "超级管理员");
        ROLE_NAMES.put(RoleConstants.CODE_AUDITOR, "代码审计");
        ROLE_NAMES.put(RoleConstants.PENETRATION_TESTER, "渗透测试");
        ROLE_NAMES.put(RoleConstants.DEVELOPER, "开发");
        ROLE_NAMES.put(RoleConstants.USER, "普通用户");

        ROLE_DESCRIPTIONS = new HashMap<>();
        ROLE_DESCRIPTIONS.put(RoleConstants.SUPER_ADMIN, "拥有平台全部菜单与配置权限");
        ROLE_DESCRIPTIONS.put(RoleConstants.CODE_AUDITOR, "负责代码审计、漏洞台账与审计项目");
        ROLE_DESCRIPTIONS.put(RoleConstants.PENETRATION_TESTER, "负责渗透测试与漏洞验证");
        ROLE_DESCRIPTIONS.put(RoleConstants.DEVELOPER, "查看并处理分配给自己的漏洞");
        ROLE_DESCRIPTIONS.put(RoleConstants.USER, "基础只读访问");

        DEFAULT_PERMISSION_CODES.put(RoleConstants.SUPER_ADMIN, allPlatformCodes());
        DEFAULT_PERMISSION_CODES.put(RoleConstants.CODE_AUDITOR, codes(
                "dashboard", "vulnerabilities", "projects", "systems",
                "requirements", "security-designs", "security-audit-tasks", "tasks", "reports",
                "files", "profile"));
        DEFAULT_PERMISSION_CODES.put(RoleConstants.PENETRATION_TESTER, codes(
                "dashboard", "vulnerabilities", "projects", "systems",
                "security-audit-tasks", "tasks", "reports", "files", "profile"));
        DEFAULT_PERMISSION_CODES.put(RoleConstants.DEVELOPER, codes(
                "dashboard", "files", "profile"));
        DEFAULT_PERMISSION_CODES.put(RoleConstants.USER, codes(
                "dashboard", "files", "profile"));
    }

    public static List<String> listRoleCodes() {
        return Arrays.asList(
                RoleConstants.SUPER_ADMIN,
                RoleConstants.CODE_AUDITOR,
                RoleConstants.PENETRATION_TESTER,
                RoleConstants.DEVELOPER,
                RoleConstants.USER);
    }

    public static boolean isKnownRole(String role) {
        return role != null && ROLE_NAMES.containsKey(role.trim().toLowerCase());
    }

    public static String normalizeRole(String role) {
        if (role == null) {
            throw new IllegalArgumentException("角色不能为空");
        }
        String normalized = role.trim().toLowerCase();
        if (!isKnownRole(normalized)) {
            throw new IllegalArgumentException("未知角色: " + role);
        }
        return normalized;
    }

    public static Set<String> defaultPermissionCodes(String role) {
        String normalized = normalizeRole(role);
        if (RoleConstants.SUPER_ADMIN.equals(normalized)) {
            return allPlatformCodes();
        }
        return DEFAULT_PERMISSION_CODES.getOrDefault(normalized, Collections.emptySet());
    }

    private static Set<String> codes(String... items) {
        return new HashSet<>(Arrays.asList(items));
    }

    private static Set<String> allPlatformCodes() {
        return codes(
                "dashboard", "vulnerabilities", "projects", "systems",
                "requirements", "security-designs", "security-audit-tasks", "tasks", "reports",
                "files", "users", "roles", "system",
                "owasp-top10", "templates", "coding-config", "mail-config", "logs", "profile");
    }
}
