CREATE TABLE IF NOT EXISTS sast_integration_config (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    enabled TINYINT(1) NOT NULL DEFAULT 0 COMMENT '是否启用代码审计平台同步接入',
    sync_token VARCHAR(512) NULL COMMENT 'X-Integration-Token 共享密钥',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='代码审计平台集成配置';

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '代码审计集成', 'sast-integration-config', '/system/sast-integration-config', 'system', 5, 'Security'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'sast-integration-config');

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '管理代码审计集成', 'sast-integration-config-manage', '', 'sast-integration-config', 10, 'Settings'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'sast-integration-config-manage');

UPDATE permissions
SET order_num = 6
WHERE code = 'mail-config' AND parent_code = 'system';

UPDATE permissions
SET order_num = 7
WHERE code = 'logs' AND parent_code = 'system';

UPDATE permissions
SET order_num = 9
WHERE code = 'vuln-tags' AND parent_code = 'system';

INSERT INTO role_permissions (role, permission_id, created_at)
SELECT 'super_admin', p.id, NOW()
FROM permissions p
WHERE p.code IN ('sast-integration-config', 'sast-integration-config-manage')
  AND NOT EXISTS (
      SELECT 1
      FROM role_permissions rp
      WHERE rp.role = 'super_admin' AND rp.permission_id = p.id
  );

INSERT INTO user_permissions (user_id, permission_id, created_at)
SELECT u.id, p.id, NOW()
FROM users u
JOIN permissions p ON p.code IN ('sast-integration-config', 'sast-integration-config-manage')
WHERE u.role = 'super_admin'
  AND NOT EXISTS (
      SELECT 1
      FROM user_permissions up
      WHERE up.user_id = u.id AND up.permission_id = p.id
  );
