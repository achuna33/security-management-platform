package com.codeaudit.code_audit_backend.config;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * 角色默认菜单与操作权限的单一数据源。
 * DataInitializer 与 RbacServiceImpl.resetRoleDefaults 均引用此处，避免两处配置漂移。
 */
public final class RbacDefaults {

    private RbacDefaults() {
    }

    public static final List<String> ADMIN_MENUS = Collections.unmodifiableList(Arrays.asList(
            "dashboard", "ai_audit", "projects", "audit_tasks", "agent_records", "vulnerabilities", "component_risk",
            "relation_graph_query", "sast_rules", "env_variables", "user_management",
            "system_management", "system_management_systems", "business_line_management",
            "system_monitor", "system_monitor_task",
            "system_monitor_resource", "system_monitor_host", "system_monitor_connection", "settings",
            "defect_audit", "cpg_visualization",
            "vuln_ops", "vuln_ops_dashboard", "vuln_ops_vulnerabilities", "vuln_ops_my",
            "vuln_ops_approvals", "vuln_ops_projects", "vuln_ops_systems", "vuln_ops_reports",
            "vuln_ops_sla"
    ));

    public static final List<String> ADMIN_PERMISSIONS = Collections.unmodifiableList(Arrays.asList(
            "project:create", "project:update", "user:create", "user:update", "user:status",
            "vulnerability:delete", "vulnerability:update_status", "webhook:manage",
            "system:logs:view", "system:ai-logs:view",
            "finding:evidence:view",
            "security-agent:view", "security-agent:run", "security-agent:verify",
            "security-agent:evidence:export"
    ));

    public static final List<String> USER_MENUS = Collections.unmodifiableList(Arrays.asList(
            "dashboard", "ai_audit", "projects", "audit_tasks", "agent_records", "vulnerabilities", "component_risk",
            "relation_graph_query", "defect_audit", "cpg_visualization",
            "vuln_ops", "vuln_ops_dashboard", "vuln_ops_my"
    ));

    public static final List<String> USER_PERMISSIONS = Collections.unmodifiableList(
            Arrays.asList("project:update", "security-agent:view")
    );

    /**
     * 已退役菜单（页面与接口均已下线，TODO-234）：不再播种、不进默认授权。
     * 存量库由 DataInitializer 启动时把菜单行置为禁用（不删行）；
     * RbacServiceImpl 读写授权时忽略这些键，避免持有退役前旧授权的角色保存失败。
     */
    public static final List<String> RETIRED_MENU_KEYS = Collections.unmodifiableList(
            Collections.singletonList("repositories"));
}
