-- RBAC 种子数据（Docker 新库首次部署时 DataInitializer 未运行时手工执行）
USE aicodeaudit;

INSERT IGNORE INTO roles (role_code, role_name, enabled, create_time, update_time) VALUES
('SUPER_ADMIN', '超级管理员', 1, NOW(), NOW()),
('ADMIN', '管理员', 1, NOW(), NOW()),
('USER', '普通用户', 1, NOW(), NOW());

INSERT IGNORE INTO menus (menu_key, menu_name, parent_key, path, sort_order, enabled, create_time, update_time) VALUES
('dashboard', '仪表盘', NULL, '/', 1, 1, NOW(), NOW()),
('ai_audit', 'AI 审计', NULL, '/ai-audit', 2, 1, NOW(), NOW()),
('projects', '项目管理', NULL, '/projects', 3, 1, NOW(), NOW()),
('audit_tasks', '审计任务', NULL, '/audit-tasks', 4, 1, NOW(), NOW()),
('vulnerabilities', '扫描漏洞', NULL, '/vulnerabilities', 5, 1, NOW(), NOW()),
('component_risk', '组件风险', NULL, '/components', 41, 1, NOW(), NOW()),
('repositories', '代码仓库', NULL, '/repositories', 5, 1, NOW(), NOW()),
('relation_graph_query', '关系图查询', NULL, '/relation-graph-query', 6, 1, NOW(), NOW()),
('sast_rules', 'SAST规则配置', NULL, '/sast-rules', 7, 1, NOW(), NOW()),
('env_variables', '环境变量', NULL, '/env-variables', 8, 1, NOW(), NOW()),
('user_management', '用户管理', NULL, '/user-management', 9, 1, NOW(), NOW()),
('rbac_management', '角色权限', NULL, '/role-permissions', 10, 1, NOW(), NOW()),
('system_management', '系统管理', NULL, '/system-management', 11, 1, NOW(), NOW()),
('system_management_systems', '系统列表', 'system_management', '/system-management', 12, 1, NOW(), NOW()),
('business_line_management', '战队管理', 'system_management', '/system-management/business-lines', 13, 1, NOW(), NOW()),
('system_monitor', '系统监控', NULL, '/system-monitor', 14, 1, NOW(), NOW()),
('system_monitor_task', '任务监控', 'system_monitor', '/system-monitor/task-monitor', 15, 1, NOW(), NOW()),
('system_monitor_resource', '系统资源监控', 'system_monitor', '/system-monitor/resource-monitor', 16, 1, NOW(), NOW()),
('system_monitor_host', '主机资源', 'system_monitor', '/system-monitor/host-resource', 17, 1, NOW(), NOW()),
('system_monitor_connection', '连接状态监控', 'system_monitor', '/system-monitor/connection-status', 18, 1, NOW(), NOW()),
('settings', '系统设置', NULL, '/settings', 19, 1, NOW(), NOW()),
('defect_audit', '缺陷审计', NULL, '/defect-audit', 20, 1, NOW(), NOW()),
('cpg_visualization', 'CPG可视化', NULL, '/cpg-visualization', 22, 1, NOW(), NOW()),
('vuln_ops', '漏洞运营', NULL, '/vuln-ops/dashboard', 23, 1, NOW(), NOW()),
('vuln_ops_dashboard', '运营看板', 'vuln_ops', '/vuln-ops/dashboard', 24, 1, NOW(), NOW()),
('vuln_ops_vulnerabilities', '漏洞台账', 'vuln_ops', '/vuln-ops/vulnerabilities', 25, 1, NOW(), NOW()),
('vuln_ops_my', '我的漏洞', 'vuln_ops', '/vuln-ops/vulnerabilities/my', 26, 1, NOW(), NOW()),
('vuln_ops_approvals', '审批管理', 'vuln_ops', '/vuln-ops/vulnerability-approvals', 27, 1, NOW(), NOW()),
('vuln_ops_projects', '审计项目', 'vuln_ops', '/vuln-ops/projects', 28, 1, NOW(), NOW()),
('vuln_ops_systems', '应用系统', 'vuln_ops', '/vuln-ops/systems', 29, 1, NOW(), NOW()),
('vuln_ops_reports', '审计报告', 'vuln_ops', '/vuln-ops/reports', 30, 1, NOW(), NOW()),
('vuln_ops_sla', 'SLA 策略', 'vuln_ops', '/vuln-ops/system/sla-policies', 31, 1, NOW(), NOW());

INSERT IGNORE INTO permissions (permission_code, permission_name, enabled, create_time, update_time) VALUES
('project:create', '创建项目', 1, NOW(), NOW()),
('project:update', '修改项目', 1, NOW(), NOW()),
('project:delete', '删除项目', 1, NOW(), NOW()),
('user:create', '创建用户', 1, NOW(), NOW()),
('user:update', '修改用户', 1, NOW(), NOW()),
('user:delete', '删除用户', 1, NOW(), NOW()),
('user:status', '启停用户', 1, NOW(), NOW()),
('vulnerability:delete', '删除漏洞', 1, NOW(), NOW()),
('vulnerability:update_status', '修改漏洞状态', 1, NOW(), NOW()),
('role:assign', '分配角色权限', 1, NOW(), NOW()),
('webhook:manage', '管理 Webhook', 1, NOW(), NOW()),
('system:data:clear', '清除系统数据', 1, NOW(), NOW()),
('system:logs:view', '查看系统日志', 1, NOW(), NOW()),
('system:ai-logs:view', '查看AI日志', 1, NOW(), NOW()),
('system:security-agent-model:manage', '管理 Security Agent 模型', 1, NOW(), NOW()),
('security-agent:view', '查看 Security Agent 任务和证据', 1, NOW(), NOW()),
('security-agent:run', '运行 Security Agent', 1, NOW(), NOW()),
('security-agent:verify', '执行 Security Agent 验证', 1, NOW(), NOW()),
('security-agent:evidence:export', '导出 Security Agent 证据', 1, NOW(), NOW());

-- SUPER_ADMIN: all menus & permissions
INSERT IGNORE INTO role_menus (role_code, menu_key, create_time)
SELECT 'SUPER_ADMIN', menu_key, NOW() FROM menus WHERE enabled = 1;

INSERT IGNORE INTO role_permissions (role_code, permission_code, create_time)
SELECT 'SUPER_ADMIN', permission_code, NOW() FROM permissions WHERE enabled = 1;

-- ADMIN menus (RbacDefaults.ADMIN_MENUS)
INSERT IGNORE INTO role_menus (role_code, menu_key, create_time) VALUES
('ADMIN', 'dashboard', NOW()), ('ADMIN', 'ai_audit', NOW()), ('ADMIN', 'projects', NOW()),
('ADMIN', 'audit_tasks', NOW()), ('ADMIN', 'vulnerabilities', NOW()), ('ADMIN', 'component_risk', NOW()),
('ADMIN', 'repositories', NOW()), ('ADMIN', 'relation_graph_query', NOW()), ('ADMIN', 'sast_rules', NOW()),
('ADMIN', 'env_variables', NOW()), ('ADMIN', 'user_management', NOW()), ('ADMIN', 'system_management', NOW()),
('ADMIN', 'system_management_systems', NOW()), ('ADMIN', 'business_line_management', NOW()),
('ADMIN', 'system_monitor', NOW()), ('ADMIN', 'system_monitor_task', NOW()),
('ADMIN', 'system_monitor_resource', NOW()), ('ADMIN', 'system_monitor_host', NOW()),
('ADMIN', 'system_monitor_connection', NOW()), ('ADMIN', 'settings', NOW()), ('ADMIN', 'defect_audit', NOW()),
('ADMIN', 'cpg_visualization', NOW()), ('ADMIN', 'vuln_ops', NOW()), ('ADMIN', 'vuln_ops_dashboard', NOW()),
('ADMIN', 'vuln_ops_vulnerabilities', NOW()), ('ADMIN', 'vuln_ops_my', NOW()), ('ADMIN', 'vuln_ops_approvals', NOW()),
('ADMIN', 'vuln_ops_projects', NOW()), ('ADMIN', 'vuln_ops_systems', NOW()), ('ADMIN', 'vuln_ops_reports', NOW()),
('ADMIN', 'vuln_ops_sla', NOW());

INSERT IGNORE INTO role_permissions (role_code, permission_code, create_time) VALUES
('ADMIN', 'project:create', NOW()), ('ADMIN', 'project:update', NOW()), ('ADMIN', 'user:create', NOW()),
('ADMIN', 'user:update', NOW()), ('ADMIN', 'user:status', NOW()), ('ADMIN', 'vulnerability:delete', NOW()),
('ADMIN', 'vulnerability:update_status', NOW()), ('ADMIN', 'webhook:manage', NOW()),
('ADMIN', 'system:logs:view', NOW()), ('ADMIN', 'system:ai-logs:view', NOW()),
('ADMIN', 'security-agent:view', NOW()), ('ADMIN', 'security-agent:run', NOW()),
('ADMIN', 'security-agent:verify', NOW()), ('ADMIN', 'security-agent:evidence:export', NOW());

-- USER menus & permissions
INSERT IGNORE INTO role_menus (role_code, menu_key, create_time) VALUES
('USER', 'dashboard', NOW()), ('USER', 'ai_audit', NOW()), ('USER', 'projects', NOW()),
('USER', 'audit_tasks', NOW()), ('USER', 'vulnerabilities', NOW()), ('USER', 'component_risk', NOW()),
('USER', 'repositories', NOW()), ('USER', 'relation_graph_query', NOW()), ('USER', 'defect_audit', NOW()),
('USER', 'cpg_visualization', NOW()), ('USER', 'vuln_ops', NOW()), ('USER', 'vuln_ops_dashboard', NOW()),
('USER', 'vuln_ops_my', NOW());

INSERT IGNORE INTO role_permissions (role_code, permission_code, create_time) VALUES
('USER', 'project:update', NOW()), ('USER', 'security-agent:view', NOW());
