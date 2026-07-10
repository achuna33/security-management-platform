CREATE TABLE IF NOT EXISTS role_permissions (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    role VARCHAR(50) NOT NULL COMMENT 'Role key, e.g. code_auditor',
    permission_id BIGINT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_role_permission (role, permission_id),
    INDEX idx_role_permissions_role (role),
    CONSTRAINT fk_role_permissions_permission FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Default menu permissions per role';

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '角色管理', 'roles', '/roles', NULL, 12, 'AdminPanelSettings'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'roles');

UPDATE permissions SET order_num = 13 WHERE code = 'users' AND order_num = 12;
UPDATE permissions SET order_num = 14 WHERE code = 'system' AND order_num = 13;
