package com.audit.util;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;

/**
 * Business permission bundles for role management UI.
 * Bundles expand to concrete permission codes when assigned.
 */
public final class PermissionBundles {

    public static final String VULN_VIEW_MY = "vuln-view-my";
    public static final String VULN_HANDLE = "vuln-handle";
    public static final String VULN_VIEW_TEAM = "vuln-view-team";
    public static final String VULN_VIEW_SOURCES = "vuln-view-sources";
    public static final String VULN_MANAGE = "vuln-manage";
    public static final String VULN_APPROVE = "vuln-approve";

    public static final class BundleDefinition {
        private final String id;
        private final String name;
        private final String description;
        private final String module;
        private final Set<String> permissionCodes;

        public BundleDefinition(
                String id,
                String name,
                String description,
                String module,
                Set<String> permissionCodes) {
            this.id = id;
            this.name = name;
            this.description = description;
            this.module = module;
            this.permissionCodes = permissionCodes;
        }

        public String getId() {
            return id;
        }

        public String getName() {
            return name;
        }

        public String getDescription() {
            return description;
        }

        public String getModule() {
            return module;
        }

        public Set<String> getPermissionCodes() {
            return permissionCodes;
        }
    }

    private static final List<BundleDefinition> DEFINITIONS = Arrays.asList(
            new BundleDefinition(
                    VULN_VIEW_MY,
                    "我的漏洞查看",
                    "查看指派给自己或参与流程的漏洞",
                    "vulnerability",
                    codes("vulnerabilities-my")),
            new BundleDefinition(
                    VULN_HANDLE,
                    "漏洞处置",
                    "提交修复与状态流转（自动附带「我的漏洞」入口）",
                    "vulnerability",
                    codes(
                            "vulnerabilities-my",
                            ActionPermissions.VULNERABILITIES_TRANSITION,
                            ActionPermissions.VULNERABILITIES_SUBMIT_FIX)),
            new BundleDefinition(
                    VULN_VIEW_TEAM,
                    "业务线漏洞查看",
                    "查看漏洞管理列表（数据范围仍由能力基线与业务线授权决定）",
                    "vulnerability",
                    codes(
                            "vulnerabilities",
                            VulnerabilityDiscoveryTypeAccess.VIEW_ALL,
                            ActionPermissions.VULNERABILITIES_EXPORT)),
            new BundleDefinition(
                    VULN_VIEW_SOURCES,
                    "漏洞来源标签查看",
                    "按发现来源控制漏洞管理页标签页可见性",
                    "vulnerability",
                    codes(
                            VulnerabilityDiscoveryTypeAccess.VIEW_ALL,
                            VulnerabilityDiscoveryTypeAccess.VIEW_CODE_AUDIT,
                            VulnerabilityDiscoveryTypeAccess.VIEW_PENETRATION_TEST,
                            VulnerabilityDiscoveryTypeAccess.VIEW_MONITORING,
                            VulnerabilityDiscoveryTypeAccess.VIEW_SCAN,
                            VulnerabilityDiscoveryTypeAccess.VIEW_SCA,
                            VulnerabilityDiscoveryTypeAccess.VIEW_OTHER)),
            new BundleDefinition(
                    VULN_MANAGE,
                    "漏洞全量管理",
                    "漏洞列表入口及创建、编辑、导入导出、指派、关闭等管理动作",
                    "vulnerability",
                    codes(
                            "vulnerabilities",
                            VulnerabilityDiscoveryTypeAccess.VIEW_ALL,
                            VulnerabilityDiscoveryTypeAccess.VIEW_CODE_AUDIT,
                            VulnerabilityDiscoveryTypeAccess.VIEW_PENETRATION_TEST,
                            VulnerabilityDiscoveryTypeAccess.VIEW_MONITORING,
                            VulnerabilityDiscoveryTypeAccess.VIEW_SCAN,
                            VulnerabilityDiscoveryTypeAccess.VIEW_SCA,
                            VulnerabilityDiscoveryTypeAccess.VIEW_OTHER,
                            ActionPermissions.VULNERABILITIES_CREATE,
                            ActionPermissions.VULNERABILITIES_EDIT,
                            ActionPermissions.VULNERABILITIES_DELETE,
                            ActionPermissions.VULNERABILITIES_IMPORT,
                            ActionPermissions.VULNERABILITIES_EXPORT,
                            ActionPermissions.VULNERABILITIES_ASSIGN,
                            ActionPermissions.VULNERABILITIES_TRANSITION,
                            ActionPermissions.VULNERABILITIES_SUBMIT_FIX,
                            ActionPermissions.VULNERABILITIES_IGNORE,
                            ActionPermissions.VULNERABILITIES_APPROVE,
                            ActionPermissions.VULNERABILITIES_CLOSE,
                            ActionPermissions.VULNERABILITIES_CLOSE_NON_VULNERABILITY)),
            new BundleDefinition(
                    VULN_APPROVE,
                    "漏洞审批",
                    "审批忽略/延期申请（自动附带审批页入口）",
                    "vulnerability",
                    codes(
                            "vulnerability-approvals",
                            ActionPermissions.VULNERABILITIES_APPROVE,
                            ActionPermissions.VULNERABILITIES_IGNORE)));

    private PermissionBundles() {
    }

    public static List<BundleDefinition> definitions() {
        return DEFINITIONS;
    }

    public static Set<String> codesForBundle(String bundleId) {
        for (BundleDefinition definition : DEFINITIONS) {
            if (definition.getId().equals(bundleId)) {
                return definition.getPermissionCodes();
            }
        }
        return Collections.emptySet();
    }

    private static Set<String> codes(String... items) {
        return Collections.unmodifiableSet(new java.util.HashSet<>(Arrays.asList(items)));
    }
}
