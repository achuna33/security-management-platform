package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.service.UserService;
import java.security.SecureRandom;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * 数据初始化组件，在应用启动时创建默认管理员用户和默认项目
 */
@Component
public class DataInitializer implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(DataInitializer.class);
    private static final int PROD_ADMIN_PASSWORD_MIN_LENGTH = 12;
    private static final String ADMIN_USERNAME = "admin";
    private static final String ADMIN_INITIAL_PASSWORD_ENV = "ADMIN_INITIAL_PASSWORD";

    @Autowired
    private Environment environment;

    @Autowired
    private UserService userService;

    @Autowired
    private EnvVariableRepository envVariableRepository;
    @Autowired
    private RoleRepository roleRepository;
    @Autowired
    private MenuRepository menuRepository;
    @Autowired
    private PermissionRepository permissionRepository;
    @Autowired
    private RoleMenuRepository roleMenuRepository;
    @Autowired
    private RolePermissionRepository rolePermissionRepository;
    @Autowired
    private UserRepository userRepository;

    @Override
    public void run(ApplicationArguments args) throws Exception {
        try {
            initAdminUserIfAbsent();
        } catch (Exception e) {
            log.error("Error initializing admin user: {}", e.getMessage());
        }

        try {
            initRbacDefaults();
        } catch (Exception e) {
            log.error("Error initializing RBAC defaults: {}", e.getMessage(), e);
        }

        try {
            String def = AuditPromptDefaults.DEFAULT_TEMPLATE;
            Optional<EnvVariable> auditOpt = envVariableRepository.findByVarName("Audit_prompt");
            if (auditOpt.isPresent()) {
                EnvVariable ev = auditOpt.get();
                String v = ev.getVarValue();
                if (!StringUtils.hasText(v)) {
                    ev.setVarValue(def);
                    envVariableRepository.save(ev);
                    log.info("Audit_prompt var_value was empty; filled with default template");
                } else if (def.startsWith(v) && v.length() < def.length()) {
                    // 历史 VARCHAR(1000) 等导致的截断：当前值是完整默认模板的前缀
                    ev.setVarValue(def);
                    envVariableRepository.save(ev);
                    log.info("Audit_prompt repaired: replaced truncated value with full default template");
                } else if (shouldUpgradeAuditPrompt(v)) {
                    ev.setVarValue(def);
                    envVariableRepository.save(ev);
                    log.info("Audit_prompt upgraded to strict taint-triad template (source→sink→no sanitizer)");
                }
            } else {
                EnvVariable auditPrompt = new EnvVariable();
                auditPrompt.setVarName("Audit_prompt");
                auditPrompt.setVarDescription("AI 代码审计提示词模板。占位符：{Type}、{Slink}、{RulePattern}、{Stack}、{Code}、{CodeBlocks}。");
                auditPrompt.setVarValue(def);
                auditPrompt.setVarType("STRING");
                auditPrompt.setEnabled(true);
                envVariableRepository.save(auditPrompt);
                log.info("Default Audit_prompt env variable created with full prompt template");
            }
        } catch (Exception e) {
            log.error("Error initializing Audit_prompt: {}", e.getMessage(), e);
        }

        try {
            Optional<EnvVariable> graphModeOpt = envVariableRepository.findByVarName("JavaSource_graph");
            if (!graphModeOpt.isPresent()) {
                EnvVariable graphMode = new EnvVariable();
                graphMode.setVarName("JavaSource_graph");
                graphMode.setVarDescription("Java 源码调用图算法开关：AST(默认) / JavaParser");
                graphMode.setVarValue(CallGraphSettingsDefaults.DEFAULT_JAVA_SOURCE_GRAPH);
                graphMode.setVarType("STRING");
                graphMode.setEnabled(true);
                envVariableRepository.save(graphMode);
                log.info("Default JavaSource_graph env variable created: {}",
                        CallGraphSettingsDefaults.DEFAULT_JAVA_SOURCE_GRAPH);
            } else {
                EnvVariable graphMode = graphModeOpt.get();
                if ("JavaParser".equalsIgnoreCase(graphMode.getVarValue())) {
                    graphMode.setVarValue(CallGraphSettingsDefaults.DEFAULT_JAVA_SOURCE_GRAPH);
                    graphMode.setVarDescription("Java 源码调用图算法开关：AST(默认) / JavaParser");
                    envVariableRepository.save(graphMode);
                    log.info("Migrated JavaSource_graph from JavaParser to {}",
                            CallGraphSettingsDefaults.DEFAULT_JAVA_SOURCE_GRAPH);
                }
            }
        } catch (Exception e) {
            log.error("Error initializing JavaSource_graph: {}", e.getMessage(), e);
        }

        try {
            syncDifyApiUrlFromOsEnvironment();
        } catch (Exception e) {
            log.error("Error initializing DIFY_API_URL from environment: {}", e.getMessage());
        }
    }

    private boolean shouldUpgradeAuditPrompt(String value) {
        if (!StringUtils.hasText(value)) {
            return false;
        }
        String trimmed = value.trim();
        // 已含严格污点三条件判定 → 无需升级
        if (trimmed.contains(AuditPromptDefaults.TAINT_TRIAD_MARKER)) {
            return false;
        }
        // 旧版「仅 JSON」模板
        if (trimmed.contains(AuditPromptDefaults.LEGACY_JSON_ONLY_MARKER)) {
            return true;
        }
        // 内置模板谱系（二选一 / JSON 优先 / 思考后输出）但缺少严格污点三条件 → 升级
        if (trimmed.contains(AuditPromptDefaults.BINARY_CONCLUSION_MARKER)
                || trimmed.contains(AuditPromptDefaults.JSON_PREFERRED_MARKER)
                || trimmed.contains(AuditPromptDefaults.JSON_AFTER_THINKING_MARKER)) {
            return true;
        }
        // 更旧的「还不确定」最终结论模板（避免覆盖完全自定义的用户提示词）
        return trimmed.contains("仅当已阅读 Sink") && trimmed.contains("还不确定");
    }

    private void initAdminUserIfAbsent() {
        if (userService.getUserByUsername(ADMIN_USERNAME) != null) {
            log.info("Admin user already exists");
            return;
        }
        boolean productionLike = BootstrapProfiles.isProductionLike(environment);
        String password = resolveInitialAdminPassword(productionLike);

        User adminUser = new User();
        adminUser.setUsername(ADMIN_USERNAME);
        adminUser.setPassword(password);
        adminUser.setEmail("admin@example.com");
        adminUser.setRole(User.UserRole.admin);
        adminUser.setStatus(User.UserStatus.active);

        userService.registerUser(adminUser);
        if (productionLike) {
            log.warn("已创建管理员用户 {}，初始密码见上方日志或 .env 中的 {}", ADMIN_USERNAME, ADMIN_INITIAL_PASSWORD_ENV);
        } else {
            log.warn("开发环境：已创建默认管理员 {} / 123456，请勿用于生产", ADMIN_USERNAME);
        }
    }

    private String resolveInitialAdminPassword(boolean productionLike) {
        String fromEnv = System.getenv(ADMIN_INITIAL_PASSWORD_ENV);
        if (StringUtils.hasText(fromEnv)) {
            String trimmed = fromEnv.trim();
            if (productionLike && trimmed.length() < PROD_ADMIN_PASSWORD_MIN_LENGTH) {
                throw new IllegalStateException(
                        ADMIN_INITIAL_PASSWORD_ENV + " 在生产环境至少需要 "
                                + PROD_ADMIN_PASSWORD_MIN_LENGTH + " 个字符");
            }
            return trimmed;
        }
        if (productionLike) {
            String generated = generateRandomPassword(20);
            log.warn("============================================================");
            log.warn("首次启动已创建 admin，初始密码（请立即登录修改）: {}", generated);
            log.warn("建议在 .env 设置 {} 以便重装/多节点一致", ADMIN_INITIAL_PASSWORD_ENV);
            log.warn("============================================================");
            return generated;
        }
        return "123456";
    }

    private static String generateRandomPassword(int length) {
        final String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%";
        SecureRandom random = new SecureRandom();
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(alphabet.charAt(random.nextInt(alphabet.length())));
        }
        return sb.toString();
    }

    /**
     * 将 OS/Compose 注入的 DIFY_API_URL 同步到 env_variables；
     * 生产 profile 下若库中为 localhost 等不可达地址则覆盖。
     */
    private void syncDifyApiUrlFromOsEnvironment() {
        String fromOs = System.getenv("DIFY_API_URL");
        if (!StringUtils.hasText(fromOs)) {
            return;
        }
        fromOs = fromOs.trim();
        boolean productionLike = BootstrapProfiles.isProductionLike(environment);
        String description = "Dify API 地址（含 /v1/chat-messages 等路径）";

        Optional<EnvVariable> existing = envVariableRepository.findByVarName("DIFY_API_URL");
        if (!existing.isPresent()) {
            saveDifyApiUrlEnv(description, fromOs);
            log.info("DIFY_API_URL 已从环境变量写入 env_variables: {}", fromOs);
            return;
        }

        EnvVariable ev = existing.get();
        String current = ev.getVarValue();
        if (shouldReplaceDifyApiUrl(current, fromOs, productionLike)) {
            ev.setVarValue(fromOs);
            envVariableRepository.save(ev);
            log.info("DIFY_API_URL 已从环境变量更新: {} -> {}", current, fromOs);
        }
    }

    private boolean shouldReplaceDifyApiUrl(String current, String fromOs, boolean productionLike) {
        if (!StringUtils.hasText(current)) {
            return true;
        }
        String trimmed = current.trim();
        if (trimmed.equals(fromOs)) {
            return false;
        }
        if (productionLike) {
            return DifyEnvDefaults.isLocalDevEndpoint(trimmed);
        }
        return DifyEnvDefaults.isLocalDevEndpoint(trimmed);
    }

    private void saveDifyApiUrlEnv(String description, String value) {
        EnvVariable ev = new EnvVariable();
        ev.setVarName("DIFY_API_URL");
        ev.setVarValue(value);
        ev.setVarDescription(description);
        ev.setVarType("STRING");
        ev.setEnabled(true);
        envVariableRepository.save(ev);
    }

    private void initRbacDefaults() {
        seedRole("SUPER_ADMIN", "超级管理员");
        seedRole("ADMIN", "管理员");
        seedRole("USER", "普通用户");

        seedMenu("dashboard", "仪表盘", null, "/", 1);
        seedMenu("ai_audit", "AI 审计", null, "/ai-audit", 2);
        seedMenu("projects", "项目管理", null, "/projects", 3);
        seedMenu("audit_tasks", "审计任务", null, "/audit-tasks", 4);
        seedMenu("vulnerabilities", "扫描漏洞", null, "/vulnerabilities", 5);
        seedMenu("component_risk", "组件风险", null, "/components", 41);
        seedMenu("repositories", "代码仓库", null, "/repositories", 5);
        seedMenu("relation_graph_query", "关系图查询", null, "/relation-graph-query", 6);
        seedMenu("sast_rules", "SAST规则配置", null, "/sast-rules", 7);
        seedMenu("env_variables", "环境变量", null, "/env-variables", 8);
        seedMenu("user_management", "用户管理", null, "/user-management", 9);
        seedMenu("rbac_management", "角色权限", null, "/role-permissions", 10);
        seedMenu("system_management", "系统管理", null, "/system-management", 11);
        seedMenu("system_management_systems", "系统列表", "system_management", "/system-management", 12);
        seedMenu("business_line_management", "战队创建", "system_management", "/system-management/business-lines", 13);
        migrateSystemManagementMenus();
        seedMenu("system_monitor", "系统监控", null, "/system-monitor", 14);
        seedMenu("system_monitor_task", "任务监控", "system_monitor", "/system-monitor/task-monitor", 15);
        seedMenu("system_monitor_resource", "系统资源监控", "system_monitor", "/system-monitor/resource-monitor", 16);
        seedMenu("system_monitor_host", "主机资源", "system_monitor", "/system-monitor/host-resource", 17);
        seedMenu("system_monitor_connection", "连接状态监控", "system_monitor", "/system-monitor/connection-status", 18);
        seedMenu("settings", "系统设置", null, "/settings", 19);
        seedMenu("defect_audit", "缺陷审计", null, "/defect-audit", 20);
        seedMenu("taint_tracking", "污点追踪", null, "/taint-tracking", 21);
        seedMenu("cpg_visualization", "CPG可视化", null, "/cpg-visualization", 22);
        seedMenu("vuln_ops", "漏洞运营", null, "/vuln-ops/dashboard", 23);
        seedMenu("vuln_ops_dashboard", "运营看板", "vuln_ops", "/vuln-ops/dashboard", 24);
        seedMenu("vuln_ops_vulnerabilities", "漏洞台账", "vuln_ops", "/vuln-ops/vulnerabilities", 25);
        seedMenu("vuln_ops_my", "我的漏洞", "vuln_ops", "/vuln-ops/vulnerabilities/my", 26);
        seedMenu("vuln_ops_approvals", "审批管理", "vuln_ops", "/vuln-ops/vulnerability-approvals", 27);
        seedMenu("vuln_ops_projects", "审计项目", "vuln_ops", "/vuln-ops/projects", 28);
        seedMenu("vuln_ops_systems", "应用系统", "vuln_ops", "/vuln-ops/systems", 29);
        seedMenu("vuln_ops_sla", "SLA 策略", "vuln_ops", "/vuln-ops/system/sla-policies", 30);

        seedPermission("project:create", "创建项目");
        seedPermission("project:update", "修改项目");
        seedPermission("project:delete", "删除项目");
        seedPermission("user:create", "创建用户");
        seedPermission("user:update", "修改用户");
        seedPermission("user:delete", "删除用户");
        seedPermission("user:status", "启停用户");
        seedPermission("vulnerability:delete", "删除漏洞");
        seedPermission("vulnerability:update_status", "修改漏洞状态");
        seedPermission("role:assign", "分配角色权限");
        seedPermission("webhook:manage", "管理 Webhook");
        seedPermission("system:data:clear", "清除系统数据");
        seedPermission("system:logs:view", "查看系统日志");
        seedPermission("system:ai-logs:view", "查看AI日志");

        assignMenusIfEmpty("SUPER_ADMIN", allMenuKeys());
        assignMenusIfEmpty("ADMIN", RbacDefaults.ADMIN_MENUS);

        grantSystemManagementChildMenusToExistingRoles();
        grantSystemMonitorConnectionMenuToExistingRoles();
        grantComponentRiskMenuToExistingRoles();
        grantAiAuditMenuToExistingRoles();
        grantVulnOpsMenusToExistingRoles();
        assignMenusIfEmpty("USER", RbacDefaults.USER_MENUS);

        assignPermissionsIfEmpty("SUPER_ADMIN", allPermissionCodes());
        assignPermissionsIfEmpty("ADMIN", RbacDefaults.ADMIN_PERMISSIONS);
        assignPermissionsIfEmpty("USER", RbacDefaults.USER_PERMISSIONS);

        grantPermissionToRoleIfMissing("SUPER_ADMIN", "webhook:manage");
        grantPermissionToRoleIfMissing("SUPER_ADMIN", "system:data:clear");
        grantPermissionToRoleIfMissing("SUPER_ADMIN", "system:logs:view");
        grantPermissionToRoleIfMissing("SUPER_ADMIN", "system:ai-logs:view");
        grantPermissionToRoleIfMissing("ADMIN", "webhook:manage");
        grantPermissionToRoleIfMissing("ADMIN", "system:logs:view");
        grantPermissionToRoleIfMissing("ADMIN", "system:ai-logs:view");

        User admin = userService.getUserByUsername("admin");
        if (admin != null && admin.getRole() != User.UserRole.super_admin) {
            admin.setRole(User.UserRole.super_admin);
            userRepository.save(admin);
        }
    }

    private void seedRole(String code, String name) {
        if (!roleRepository.findByRoleCode(code).isPresent()) {
            RoleEntity entity = new RoleEntity();
            entity.setRoleCode(code);
            entity.setRoleName(name);
            entity.setEnabled(true);
            roleRepository.save(entity);
        }
    }

    private void seedMenu(String key, String name, String parentKey, String path, int order) {
        if (!menuRepository.findByMenuKey(key).isPresent()) {
            MenuEntity entity = new MenuEntity();
            entity.setMenuKey(key);
            entity.setMenuName(name);
            entity.setParentKey(parentKey);
            entity.setPath(path);
            entity.setSortOrder(order);
            entity.setEnabled(true);
            menuRepository.save(entity);
        }
    }

    private void seedPermission(String code, String name) {
        if (!permissionRepository.findByPermissionCode(code).isPresent()) {
            PermissionEntity entity = new PermissionEntity();
            entity.setPermissionCode(code);
            entity.setPermissionName(name);
            entity.setEnabled(true);
            permissionRepository.save(entity);
        }
    }

    private void assignMenusIfEmpty(String roleCode, List<String> menuKeys) {
        if (!roleMenuRepository.findByRoleCode(roleCode).isEmpty()) {
            return;
        }
        for (String menuKey : menuKeys) {
            RoleMenuEntity entity = new RoleMenuEntity();
            entity.setRoleCode(roleCode);
            entity.setMenuKey(menuKey);
            roleMenuRepository.save(entity);
        }
    }

    private void assignPermissionsIfEmpty(String roleCode, List<String> permissionCodes) {
        if (!rolePermissionRepository.findByRoleCode(roleCode).isEmpty()) {
            return;
        }
        for (String permissionCode : permissionCodes) {
            RolePermissionEntity entity = new RolePermissionEntity();
            entity.setRoleCode(roleCode);
            entity.setPermissionCode(permissionCode);
            rolePermissionRepository.save(entity);
        }
    }

    private void migrateSystemManagementMenus() {
        menuRepository.findByMenuKey("system_management").ifPresent(parent -> {
            if (parent.getParentKey() != null) {
                return;
            }
            parent.setPath("/system-management");
            menuRepository.save(parent);
        });
        menuRepository.findByMenuKey("business_line_management").ifPresent(menu -> {
            if (!"战队创建".equals(menu.getMenuName())) {
                menu.setMenuName("战队创建");
                menuRepository.save(menu);
            }
        });
    }

    private void grantSystemManagementChildMenusToExistingRoles() {
        List<String> childMenus = Arrays.asList("system_management_systems", "business_line_management");
        for (RoleMenuEntity roleMenu : roleMenuRepository.findAll()) {
            if (!"system_management".equals(roleMenu.getMenuKey())) {
                continue;
            }
            String roleCode = roleMenu.getRoleCode();
            for (String childKey : childMenus) {
                boolean exists = roleMenuRepository.findByRoleCode(roleCode).stream()
                        .anyMatch(rm -> childKey.equals(rm.getMenuKey()));
                if (!exists) {
                    RoleMenuEntity entity = new RoleMenuEntity();
                    entity.setRoleCode(roleCode);
                    entity.setMenuKey(childKey);
                    roleMenuRepository.save(entity);
                }
            }
        }
    }

    private void grantSystemMonitorConnectionMenuToExistingRoles() {
        List<String> childMenus = Collections.singletonList("system_monitor_connection");
        for (RoleMenuEntity roleMenu : roleMenuRepository.findAll()) {
            if (!"system_monitor".equals(roleMenu.getMenuKey())) {
                continue;
            }
            String roleCode = roleMenu.getRoleCode();
            for (String childKey : childMenus) {
                boolean exists = roleMenuRepository.findByRoleCode(roleCode).stream()
                        .anyMatch(rm -> childKey.equals(rm.getMenuKey()));
                if (!exists) {
                    RoleMenuEntity entity = new RoleMenuEntity();
                    entity.setRoleCode(roleCode);
                    entity.setMenuKey(childKey);
                    roleMenuRepository.save(entity);
                }
            }
        }
    }

    private void grantComponentRiskMenuToExistingRoles() {
        for (RoleMenuEntity roleMenu : roleMenuRepository.findAll()) {
            if (!"vulnerabilities".equals(roleMenu.getMenuKey())) {
                continue;
            }
            String roleCode = roleMenu.getRoleCode();
            boolean exists = roleMenuRepository.findByRoleCode(roleCode).stream()
                    .anyMatch(rm -> "component_risk".equals(rm.getMenuKey()));
            if (!exists) {
                RoleMenuEntity entity = new RoleMenuEntity();
                entity.setRoleCode(roleCode);
                entity.setMenuKey("component_risk");
                roleMenuRepository.save(entity);
            }
        }
    }

    private void grantAiAuditMenuToExistingRoles() {
        for (String roleCode : Arrays.asList("SUPER_ADMIN", "ADMIN", "USER")) {
            grantMenuToRoleIfMissing(roleCode, "ai_audit");
        }
    }

    private void grantVulnOpsMenusToExistingRoles() {
        List<String> adminMenus = Arrays.asList(
                "vuln_ops", "vuln_ops_dashboard", "vuln_ops_vulnerabilities", "vuln_ops_my",
                "vuln_ops_approvals", "vuln_ops_projects", "vuln_ops_systems", "vuln_ops_sla"
        );
        for (String roleCode : Arrays.asList("SUPER_ADMIN", "ADMIN")) {
            for (String menuKey : adminMenus) {
                grantMenuToRoleIfMissing(roleCode, menuKey);
            }
        }
        for (String menuKey : Arrays.asList("vuln_ops", "vuln_ops_dashboard", "vuln_ops_my")) {
            grantMenuToRoleIfMissing("USER", menuKey);
        }
        menuRepository.findByMenuKey("vulnerabilities").ifPresent(menu -> {
            if (!"扫描漏洞".equals(menu.getMenuName())) {
                menu.setMenuName("扫描漏洞");
                menuRepository.save(menu);
            }
        });
    }

    private void grantMenuToRoleIfMissing(String roleCode, String menuKey) {
        boolean exists = roleMenuRepository.findByRoleCode(roleCode).stream()
                .anyMatch(rm -> menuKey.equals(rm.getMenuKey()));
        if (!exists) {
            RoleMenuEntity entity = new RoleMenuEntity();
            entity.setRoleCode(roleCode);
            entity.setMenuKey(menuKey);
            roleMenuRepository.save(entity);
        }
    }

    private void grantPermissionToRoleIfMissing(String roleCode, String permissionCode) {
        boolean exists = rolePermissionRepository.findByRoleCode(roleCode).stream()
                .anyMatch(rp -> permissionCode.equals(rp.getPermissionCode()));
        if (!exists) {
            RolePermissionEntity entity = new RolePermissionEntity();
            entity.setRoleCode(roleCode);
            entity.setPermissionCode(permissionCode);
            rolePermissionRepository.save(entity);
        }
    }

    private List<String> allMenuKeys() {
        return menuRepository.findByEnabledTrueOrderBySortOrderAscIdAsc().stream()
                .map(MenuEntity::getMenuKey)
                .collect(java.util.stream.Collectors.toList());
    }

    private List<String> allPermissionCodes() {
        return permissionRepository.findByEnabledTrueOrderByIdAsc().stream()
                .map(PermissionEntity::getPermissionCode)
                .collect(java.util.stream.Collectors.toList());
    }
}
