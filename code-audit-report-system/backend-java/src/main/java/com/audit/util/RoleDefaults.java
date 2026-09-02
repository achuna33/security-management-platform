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
        ROLE_NAMES.put(RoleConstants.CODE_AUDITOR, "安全审计人员");
        ROLE_NAMES.put(RoleConstants.PENETRATION_TESTER, "安全测试人员");
        ROLE_NAMES.put(RoleConstants.DEVELOPER, "开发人员");
        ROLE_NAMES.put(RoleConstants.USER, "需求人员");

        ROLE_DESCRIPTIONS = new HashMap<>();
        ROLE_DESCRIPTIONS.put(RoleConstants.SUPER_ADMIN, "拥有平台全部菜单与配置权限");
        ROLE_DESCRIPTIONS.put(RoleConstants.CODE_AUDITOR, "负责漏洞治理、代码审计、需求安全评审与审计报告");
        ROLE_DESCRIPTIONS.put(RoleConstants.PENETRATION_TESTER, "负责漏洞治理、安全测试、需求安全评审与审计报告");
        ROLE_DESCRIPTIONS.put(RoleConstants.DEVELOPER, "处理分配给自己的漏洞并参与整改协作");
        ROLE_DESCRIPTIONS.put(RoleConstants.USER, "发起需求评审、查看安全设计要求并跟踪审计进度");

        DEFAULT_PERMISSION_CODES.put(RoleConstants.SUPER_ADMIN, allPlatformCodes());
        DEFAULT_PERMISSION_CODES.put(RoleConstants.CODE_AUDITOR, codes(
                "dashboard", "vulnerabilities",
                "vulnerabilities-view-all",
                "vulnerabilities-view-code-audit",
                "vulnerabilities-view-penetration-test",
                "vulnerabilities-view-monitoring",
                "vulnerabilities-view-scan",
                "vulnerabilities-view-sca",
                "vulnerabilities-view-other",
                "vulnerabilities-create", "vulnerabilities-edit", "vulnerabilities-import", "vulnerabilities-export",
                "vulnerabilities-assign", "vulnerabilities-transition", "vulnerabilities-submit-fix",
                "vulnerabilities-ignore", "vulnerabilities-approve", "vulnerabilities-close",
                "vulnerabilities-close-non-vulnerability",
                "vulnerability-approvals", "projects",
                "projects-create", "projects-edit",
                "systems", "systems-list", "host-assets-list", "business-lines",
                "systems-create", "systems-edit", "systems-import-create",
                "host-assets-import-create",
                "requirements", "security-designs", "security-audit-tasks",
                "password-audits", "password-audits-create", "password-audits-cancel", "password-audits-export",
                "tasks",
                "reports", "reports-export",
                "files", "profile", "vuln-tags", "vuln-tags-manage"));
        DEFAULT_PERMISSION_CODES.put(RoleConstants.PENETRATION_TESTER, codes(
                "dashboard", "vulnerabilities",
                "vulnerabilities-view-all",
                "vulnerabilities-view-code-audit",
                "vulnerabilities-view-penetration-test",
                "vulnerabilities-view-monitoring",
                "vulnerabilities-view-scan",
                "vulnerabilities-view-sca",
                "vulnerabilities-view-other",
                "vulnerabilities-create", "vulnerabilities-edit", "vulnerabilities-import", "vulnerabilities-export",
                "vulnerabilities-assign", "vulnerabilities-transition", "vulnerabilities-submit-fix",
                "vulnerabilities-ignore", "vulnerabilities-approve", "vulnerabilities-close",
                "vulnerabilities-close-non-vulnerability",
                "vulnerability-approvals", "projects",
                "projects-create", "projects-edit",
                "systems", "systems-list", "host-assets-list", "business-lines",
                "systems-create", "systems-edit", "systems-import-create",
                "host-assets-import-create",
                "requirements", "security-designs", "security-audit-tasks",
                "password-audits", "password-audits-create", "password-audits-cancel", "password-audits-export",
                "tasks",
                "reports", "reports-export", "files", "profile", "vuln-tags", "vuln-tags-manage"));
        DEFAULT_PERMISSION_CODES.put(RoleConstants.DEVELOPER, codes(
                "dashboard", "vulnerabilities-my", "vulnerabilities-transition", "vulnerabilities-submit-fix",
                "tasks", "files", "profile"));
        DEFAULT_PERMISSION_CODES.put(RoleConstants.USER, codes(
                "dashboard", "requirements", "security-designs", "security-audit-tasks",
                "projects", "systems", "systems-list", "host-assets-list", "tasks", "files", "profile"));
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
                "dashboard", "vulnerabilities-my",
                "vulnerabilities", "vulnerabilities-create", "vulnerabilities-edit", "vulnerabilities-delete",
                "vulnerabilities-view-all",
                "vulnerabilities-view-code-audit",
                "vulnerabilities-view-penetration-test",
                "vulnerabilities-view-monitoring",
                "vulnerabilities-view-scan",
                "vulnerabilities-view-sca",
                "vulnerabilities-view-other",
                "vulnerabilities-import", "vulnerabilities-export", "vulnerabilities-assign",
                "vulnerabilities-transition", "vulnerabilities-submit-fix",
                "vulnerabilities-ignore", "vulnerabilities-approve",
                "vulnerabilities-close", "vulnerabilities-close-non-vulnerability",
                "vulnerability-approvals",
                "projects", "projects-create", "projects-edit", "projects-delete",
                "systems", "systems-list", "host-assets-list", "business-lines",
                "systems-create", "systems-edit", "systems-delete",
                "systems-import-create", "systems-import-overwrite", "systems-push-sast",
                "host-assets-import-create", "host-assets-import-overwrite",
                "requirements", "security-designs", "security-audit-tasks",
                "password-audits", "password-audits-create", "password-audits-cancel", "password-audits-export",
                "tasks",
                "reports", "reports-export",
                "files", "users", "users-manage", "roles", "roles-manage", "system",
                "owasp-top10", "sla-policies", "sla-policies-manage",
                "templates", "templates-manage", "coding-config",
                "sast-integration-config", "sast-integration-config-manage",
                "mail-config", "mail-config-manage", "logs", "logs-view",
                "vuln-tags", "vuln-tags-manage",
                "password-dictionary", "password-dictionary-manage", "profile");
    }
}
