CREATE TABLE IF NOT EXISTS host_assets (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(255) NOT NULL COMMENT '主机名称',
    main_ip VARCHAR(128) NULL COMMENT '主机 IP',
    env VARCHAR(64) NULL COMMENT '环境',
    center_name VARCHAR(255) NULL COMMENT '中心名称',
    team_name VARCHAR(255) NULL COMMENT '战队名称',
    system_name VARCHAR(255) NULL COMMENT '系统名称',
    sub_system_name VARCHAR(255) NULL COMMENT '子系统名称',
    system_number VARCHAR(128) NULL COMMENT '系统编号',
    development_support_personnel VARCHAR(255) NULL COMMENT '开发支持人员',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_host_assets_main_ip (main_ip)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='主机资产';

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '主机资产', 'host-assets-list', '/assets/hosts', 'systems', 2, 'Database'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'host-assets-list');

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '导入主机资产', 'host-assets-import', '', 'host-assets-list', 10, 'Upload'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'host-assets-import');

UPDATE permissions
SET name = '资产管理',
    icon = 'Domain'
WHERE code = 'systems';

UPDATE permissions
SET order_num = 2
WHERE code = 'host-assets-list';

UPDATE permissions
SET order_num = 3
WHERE code = 'business-lines';

INSERT INTO role_permissions (role, permission_id, created_at)
SELECT r.role, p.id, NOW()
FROM (
    SELECT 'code_auditor' AS role
    UNION ALL
    SELECT 'penetration_tester' AS role
    UNION ALL
    SELECT 'user' AS role
) r
JOIN permissions p ON p.code IN ('systems', 'systems-list', 'business-lines', 'host-assets-list')
WHERE NOT EXISTS (
    SELECT 1
    FROM role_permissions rp
    WHERE rp.role = r.role AND rp.permission_id = p.id
);

INSERT INTO role_permissions (role, permission_id, created_at)
SELECT r.role, p.id, NOW()
FROM (
    SELECT 'code_auditor' AS role
    UNION ALL
    SELECT 'penetration_tester' AS role
) r
JOIN permissions p ON p.code = 'host-assets-import'
WHERE NOT EXISTS (
    SELECT 1
    FROM role_permissions rp
    WHERE rp.role = r.role AND rp.permission_id = p.id
);

INSERT INTO user_permissions (user_id, permission_id, created_at)
SELECT u.id, p.id, NOW()
FROM users u
JOIN permissions p ON p.code IN ('systems', 'systems-list', 'business-lines', 'host-assets-list')
WHERE u.role IN ('code_auditor', 'penetration_tester', 'user')
  AND NOT EXISTS (
      SELECT 1
      FROM user_permissions up
      WHERE up.user_id = u.id AND up.permission_id = p.id
  );

INSERT INTO user_permissions (user_id, permission_id, created_at)
SELECT u.id, p.id, NOW()
FROM users u
JOIN permissions p ON p.code = 'host-assets-import'
WHERE u.role IN ('code_auditor', 'penetration_tester')
  AND NOT EXISTS (
      SELECT 1
      FROM user_permissions up
      WHERE up.user_id = u.id AND up.permission_id = p.id
  );
