-- Action-level import/export permissions (menu parents: vulnerabilities / reports)

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '漏洞导入', 'vulnerabilities-import', '', 'vulnerabilities', 10, 'Upload'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'vulnerabilities-import');

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '漏洞导出', 'vulnerabilities-export', '', 'vulnerabilities', 11, 'Download'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'vulnerabilities-export');

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '报告导出', 'reports-export', '', 'reports', 10, 'FileCopy'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'reports-export');

-- Grant to built-in security roles that already manage vulns / reports
INSERT INTO role_permissions (role, permission_id, created_at)
SELECT roles.role, p.id, NOW()
FROM (
    SELECT 'code_auditor' AS role
    UNION ALL
    SELECT 'penetration_tester' AS role
) roles
JOIN permissions p ON p.code IN (
    'vulnerabilities-import',
    'vulnerabilities-export',
    'reports-export'
)
WHERE NOT EXISTS (
    SELECT 1
    FROM role_permissions rp
    WHERE rp.role = roles.role AND rp.permission_id = p.id
);

INSERT INTO user_permissions (user_id, permission_id, created_at)
SELECT u.id, p.id, NOW()
FROM users u
JOIN permissions p ON p.code IN (
    'vulnerabilities-import',
    'vulnerabilities-export',
    'reports-export'
)
WHERE u.role IN ('code_auditor', 'penetration_tester')
  AND NOT EXISTS (
      SELECT 1
      FROM user_permissions up
      WHERE up.user_id = u.id AND up.permission_id = p.id
  );
