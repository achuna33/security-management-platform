-- Persist role metadata for built-in and custom roles.

CREATE TABLE IF NOT EXISTS roles (
    code VARCHAR(50) NOT NULL PRIMARY KEY COMMENT 'Role key, e.g. code_auditor',
    name VARCHAR(100) NOT NULL COMMENT 'Display name',
    description VARCHAR(500) NULL COMMENT 'Role description',
    capability VARCHAR(20) NOT NULL COMMENT 'admin|auditor|developer|user',
    builtin TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 = system built-in, cannot delete',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Platform roles';

INSERT INTO roles (code, name, description, capability, builtin, created_at, updated_at)
SELECT 'super_admin', '超级管理员', '拥有平台全部菜单与配置权限', 'admin', 1, NOW(), NOW()
FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM roles WHERE code = 'super_admin');

INSERT INTO roles (code, name, description, capability, builtin, created_at, updated_at)
SELECT 'code_auditor', '代码审计', '负责代码审计、漏洞台账与审计项目', 'auditor', 1, NOW(), NOW()
FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM roles WHERE code = 'code_auditor');

INSERT INTO roles (code, name, description, capability, builtin, created_at, updated_at)
SELECT 'penetration_tester', '渗透测试', '负责渗透测试与漏洞验证', 'auditor', 1, NOW(), NOW()
FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM roles WHERE code = 'penetration_tester');

INSERT INTO roles (code, name, description, capability, builtin, created_at, updated_at)
SELECT 'developer', '开发', '查看并处理分配给自己的漏洞', 'developer', 1, NOW(), NOW()
FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM roles WHERE code = 'developer');

INSERT INTO roles (code, name, description, capability, builtin, created_at, updated_at)
SELECT 'user', '普通用户', '基础只读访问', 'user', 1, NOW(), NOW()
FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM roles WHERE code = 'user');
