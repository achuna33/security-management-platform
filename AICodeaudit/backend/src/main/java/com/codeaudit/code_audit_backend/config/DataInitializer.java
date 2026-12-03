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
    @Autowired
    private com.codeaudit.code_audit_backend.repository.ComponentIgnoreRuleRepository componentIgnoreRuleRepository;

    @Override
    public void run(ApplicationArguments args) throws Exception {
        try {
            initRbacDefaults();
        } catch (Exception e) {
            log.error("Error initializing RBAC defaults: {}", e.getMessage(), e);
        }

        try {
            initAdminUserIfAbsent();
        } catch (Exception e) {
            log.error("Error initializing admin user: {}", e.getMessage());
        }

        try {
            migrateUserRoleCodes();
        } catch (Exception e) {
            log.error("Error migrating user role codes: {}", e.getMessage(), e);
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
                    log.info("Audit_prompt upgraded to strict JSON taint-triad template (source→sink→no sanitizer)");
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
            initEnvVariableDefaults();
        } catch (Exception e) {
            log.error("Error initializing env variable defaults: {}", e.getMessage(), e);
        }

        try {
            seedComponentIgnoreRules();
        } catch (Exception e) {
            log.error("Error initializing component ignore rules: {}", e.getMessage(), e);
        }
    }

    private boolean shouldUpgradeAuditPrompt(String value) {
        return AuditPromptUpgradePolicy.shouldUpgrade(value);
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
        adminUser.setRole(User.UserRole.super_admin);
        adminUser.setRoleCode("SUPER_ADMIN");
        adminUser.setStatus(User.UserStatus.active);

        userService.registerUser(adminUser);
        log.warn("已创建管理员用户 {}，初始密码见上方日志或 .env 中的 {}", ADMIN_USERNAME, ADMIN_INITIAL_PASSWORD_ENV);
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
        // 非生产档同样随机生成：裸机/演示部署常以默认 profile 运行，固定口令等于公开后门
        String generated = generateRandomPassword(20);
        log.warn("============================================================");
        log.warn("首次启动已创建 admin，初始密码（请立即登录修改）: {}", generated);
        log.warn("建议在 .env 设置 {} 以便重装/多节点一致", ADMIN_INITIAL_PASSWORD_ENV);
        log.warn("============================================================");
        return generated;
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

    private void initEnvVariableDefaults() {
        seedEnvVariableIfAbsent("Print_Graph_Log",
                "调用图解析明细日志开关：YES/NO。",
                "NO", "STRING", true);
        seedEnvVariableIfAbsent("Unzip_file_blackList",
                "全局解压/扫描黑名单前缀列表，LIST 类型 JSON 数组；会与项目级黑名单合并。",
                "[]", "LIST", true);

        seedEnvVariableIfAbsent("RAG_SEMANTIC_ROUND_MODE_ENABLED",
                "RAG 报告构建是否启用语义分轮模式：true/false。",
                "true", "STRING", true);
        seedEnvVariableIfAbsent("RAG_READ_WRITE_MODE_ENABLED",
                "RAG 知识库构建是否启用读写分离模式：true/false。",
                "true", "STRING", true);
        seedEnvVariableIfAbsent("RAG_STREAMING_ENABLED",
                "RAG 对话/报告是否启用流式响应：true/false。",
                "true", "STRING", true);
    }

    private void seedEnvVariableIfAbsent(String name, String description, String value, String type, boolean enabled) {
        if (envVariableRepository.findByVarName(name).isPresent()) {
            return;
        }
        EnvVariable ev = new EnvVariable();
        ev.setVarName(name);
        ev.setVarDescription(description);
        ev.setVarValue(value == null ? "" : value);
        ev.setVarType(StringUtils.hasText(type) ? type : "STRING");
        ev.setEnabled(enabled);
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
        seedMenu("relation_graph_query", "关系图查询", null, "/relation-graph-query", 6);
        seedMenu("sast_rules", "SAST规则配置", null, "/sast-rules", 7);
        seedMenu("env_variables", "环境变量", null, "/env-variables", 8);
        seedMenu("user_management", "用户管理", null, "/user-management", 9);
        seedMenu("rbac_management", "角色权限", null, "/role-permissions", 10);
        seedMenu("system_management", "系统管理", null, "/system-management", 11);
        seedMenu("system_management_systems", "系统列表", "system_management", "/system-management", 12);
        seedMenu("business_line_management", "战队管理", "system_management", "/system-management/business-lines", 13);
        migrateSystemManagementMenus();
        seedMenu("system_monitor", "系统监控", null, "/system-monitor", 14);
        seedMenu("system_monitor_task", "任务监控", "system_monitor", "/system-monitor/task-monitor", 15);
        seedMenu("system_monitor_resource", "系统资源监控", "system_monitor", "/system-monitor/resource-monitor", 16);
        seedMenu("system_monitor_host", "主机资源", "system_monitor", "/system-monitor/host-resource", 17);
        seedMenu("system_monitor_connection", "连接状态监控", "system_monitor", "/system-monitor/connection-status", 18);
        seedMenu("settings", "系统设置", null, "/settings", 19);
        seedMenu("defect_audit", "缺陷审计", null, "/defect-audit", 20);
        seedMenu("cpg_visualization", "CPG可视化", null, "/cpg-visualization", 22);
        seedMenu("vuln_ops", "漏洞运营", null, "/vuln-ops/dashboard", 23);
        seedMenu("vuln_ops_dashboard", "运营看板", "vuln_ops", "/vuln-ops/dashboard", 24);
        seedMenu("vuln_ops_vulnerabilities", "漏洞台账", "vuln_ops", "/vuln-ops/vulnerabilities", 25);
        seedMenu("vuln_ops_my", "我的漏洞", "vuln_ops", "/vuln-ops/vulnerabilities/my", 26);
        seedMenu("vuln_ops_approvals", "审批管理", "vuln_ops", "/vuln-ops/vulnerability-approvals", 27);
        seedMenu("vuln_ops_projects", "审计项目", "vuln_ops", "/vuln-ops/projects", 28);
        seedMenu("vuln_ops_systems", "应用系统", "vuln_ops", "/vuln-ops/systems", 29);
        seedMenu("vuln_ops_reports", "审计报告", "vuln_ops", "/vuln-ops/reports", 30);
        seedMenu("vuln_ops_sla", "SLA 策略", "vuln_ops", "/vuln-ops/system/sla-policies", 31);

        retireMenus();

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
        seedPermission("system:security-agent-model:manage", "管理 Security Agent 模型");
        seedPermission("security-agent:view", "查看 Security Agent 任务和证据");
        seedPermission("security-agent:run", "运行 Security Agent");
        seedPermission("security-agent:verify", "执行 Security Agent 验证");
        seedPermission("security-agent:evidence:export", "导出 Security Agent 证据");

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
        grantPermissionToRoleIfMissing("SUPER_ADMIN", "system:security-agent-model:manage");
        grantPermissionToRoleIfMissing("SUPER_ADMIN", "security-agent:view");
        grantPermissionToRoleIfMissing("SUPER_ADMIN", "security-agent:run");
        grantPermissionToRoleIfMissing("SUPER_ADMIN", "security-agent:verify");
        grantPermissionToRoleIfMissing("SUPER_ADMIN", "security-agent:evidence:export");
        grantPermissionToRoleIfMissing("ADMIN", "webhook:manage");
        grantPermissionToRoleIfMissing("ADMIN", "system:logs:view");
        grantPermissionToRoleIfMissing("ADMIN", "system:ai-logs:view");
        grantPermissionToRoleIfMissing("ADMIN", "security-agent:view");
        grantPermissionToRoleIfMissing("ADMIN", "security-agent:run");
        grantPermissionToRoleIfMissing("ADMIN", "security-agent:verify");
        grantPermissionToRoleIfMissing("ADMIN", "security-agent:evidence:export");
        grantPermissionToRoleIfMissing("USER", "security-agent:view");

        User admin = userService.getUserByUsername("admin");
        if (admin != null && (admin.getRole() != User.UserRole.super_admin
                || !"SUPER_ADMIN".equals(admin.getRoleCode()))) {
            admin.setRole(User.UserRole.super_admin);
            admin.setRoleCode("SUPER_ADMIN");
            userRepository.save(admin);
        }
    }

    private void migrateUserRoleCodes() {
        for (User user : userRepository.findAll()) {
            String roleCode = com.codeaudit.code_audit_backend.security.RbacRoleCodes.resolveRoleCode(
                    user.getRoleCode(),
                    user.getRole() != null ? user.getRole().name() : null
            );
            if (!roleCode.equals(user.getRoleCode())) {
                user.setRoleCode(roleCode);
                userRepository.save(user);
            }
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

    /**
     * 退役菜单（见 {@link RbacDefaults#RETIRED_MENU_KEYS}）：页面与接口均已下线，不再播种；
     * 但 seedMenu 只增不删，存量库里早先插入的菜单行在此置为禁用，使其退出角色授权树。
     * 只改 enabled 标志，不删菜单行、不动角色授权行（读写时的兼容见 RbacServiceImpl）。幂等。
     */
    private void retireMenus() {
        for (String menuKey : RbacDefaults.RETIRED_MENU_KEYS) {
            menuRepository.findByMenuKey(menuKey).ifPresent(menu -> {
                if (!Boolean.FALSE.equals(menu.getEnabled())) {
                    menu.setEnabled(false);
                    menuRepository.save(menu);
                    log.info("[RBAC] retired menu disabled: menuKey={}", menuKey);
                }
            });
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
            if (!"战队管理".equals(menu.getMenuName())) {
                menu.setMenuName("战队管理");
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
                "vuln_ops_approvals", "vuln_ops_projects", "vuln_ops_systems", "vuln_ops_reports",
                "vuln_ops_sla"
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

    /**
     * 组件忽略名单内置种子：大而稳的基础框架——开启「SAST 与 AI 分析依赖代码」时，
     * 这些组件的代码不进 Neo4j 调用图与 SAST/AI，控制图规模（资源墙）。
     * 仅在表完全为空时播种（管理员的增删结果不被覆盖）；SCA 组件清单/CVE 比对不受忽略影响。
     */
    private void seedComponentIgnoreRules() {
        if (componentIgnoreRuleRepository.count() > 0) {
            return;
        }
        String remark = "内置种子：大而稳的基础框架，控制依赖分析图规模；SCA 漏洞比对不受影响";
        String[][] seeds = {
                // Spring 全家桶
                {"MAVEN", "spring-core"}, {"MAVEN", "spring-beans"}, {"MAVEN", "spring-context"},
                {"MAVEN", "spring-aop"}, {"MAVEN", "spring-expression"}, {"MAVEN", "spring-web"},
                {"MAVEN", "spring-webmvc"}, {"MAVEN", "spring-webflux"}, {"MAVEN", "spring-jdbc"},
                {"MAVEN", "spring-tx"}, {"MAVEN", "spring-orm"}, {"MAVEN", "spring-messaging"},
                {"MAVEN", "spring-context-support"},
                {"MAVEN", "spring-security-core"}, {"MAVEN", "spring-security-web"},
                {"MAVEN", "spring-security-config"}, {"MAVEN", "spring-security-crypto"},
                {"MAVEN", "spring-boot"}, {"MAVEN", "spring-boot-autoconfigure"},
                {"MAVEN", "spring-data-commons"}, {"MAVEN", "spring-data-jpa"},
                // 日志
                {"MAVEN", "logback-classic"}, {"MAVEN", "logback-core"}, {"MAVEN", "slf4j-api"},
                {"MAVEN", "log4j-api"}, {"MAVEN", "log4j-core"}, {"MAVEN", "jul-to-slf4j"},
                // 序列化
                {"MAVEN", "jackson-core"}, {"MAVEN", "jackson-databind"}, {"MAVEN", "jackson-annotations"},
                {"MAVEN", "jackson-datatype-jsr310"}, {"MAVEN", "snakeyaml"}, {"MAVEN", "gson"},
                // Web 容器与网络
                {"MAVEN", "tomcat-embed-core"}, {"MAVEN", "tomcat-embed-el"}, {"MAVEN", "tomcat-embed-websocket"},
                {"MAVEN", "netty-common"}, {"MAVEN", "netty-handler"}, {"MAVEN", "netty-codec"},
                {"MAVEN", "netty-buffer"}, {"MAVEN", "netty-transport"}, {"MAVEN", "reactor-core"},
                // 通用工具
                {"MAVEN", "commons-lang3"}, {"MAVEN", "commons-io"}, {"MAVEN", "commons-codec"},
                {"MAVEN", "commons-collections4"}, {"MAVEN", "commons-text"}, {"MAVEN", "guava"},
                {"MAVEN", "caffeine"}, {"MAVEN", "byte-buddy"}, {"MAVEN", "asm"},
                {"MAVEN", "antlr4-runtime"}, {"MAVEN", "micrometer-commons"}, {"MAVEN", "micrometer-core"},
                {"MAVEN", "micrometer-observation"}, {"MAVEN", "hikaricp"},
                // ORM / 校验 / Servlet API
                {"MAVEN", "hibernate-core"}, {"MAVEN", "jakarta.persistence-api"},
                {"MAVEN", "javax.persistence-api"}, {"MAVEN", "hibernate-validator"},
                {"MAVEN", "jakarta.validation-api"}, {"MAVEN", "mybatis"}, {"MAVEN", "mybatis-spring"},
                {"MAVEN", "jakarta.servlet-api"}, {"MAVEN", "javax.servlet-api"},
                // 常见前端基础库（node_modules 体积大头）
                {"NPM", "react"}, {"NPM", "react-dom"}, {"NPM", "vue"}, {"NPM", "core-js"},
                {"NPM", "tslib"}, {"NPM", "axios"}, {"NPM", "moment"}, {"NPM", "dayjs"},
                {"NPM", "lodash"},
        };
        for (String[] seed : seeds) {
            com.codeaudit.code_audit_backend.entity.ComponentIgnoreRule rule =
                    new com.codeaudit.code_audit_backend.entity.ComponentIgnoreRule();
            rule.setEcosystem(seed[0]);
            rule.setComponentName(seed[1]);
            rule.setRemark(remark);
            rule.setEnabled(true);
            componentIgnoreRuleRepository.save(rule);
        }
        log.info("Component ignore rules seeded: {} entries", seeds.length);
    }
}
