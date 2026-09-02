ALTER TABLE sast_integration_config
    ADD COLUMN api_base_url VARCHAR(512) NULL COMMENT '代码审计平台 API 地址';

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '推送代码审计平台', 'systems-push-sast', '', 'systems-list', 15, 'CloudUpload'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'systems-push-sast');

INSERT INTO role_permissions (role, permission_id, created_at)
SELECT 'super_admin', p.id, NOW()
FROM permissions p
WHERE p.code = 'systems-push-sast'
  AND NOT EXISTS (
      SELECT 1
      FROM role_permissions rp
      WHERE rp.role = 'super_admin' AND rp.permission_id = p.id
  );

INSERT INTO user_permissions (user_id, permission_id, created_at)
SELECT u.id, p.id, NOW()
FROM users u
JOIN permissions p ON p.code = 'systems-push-sast'
WHERE u.role = 'super_admin'
  AND NOT EXISTS (
      SELECT 1
      FROM user_permissions up
      WHERE up.user_id = u.id AND up.permission_id = p.id
  );
