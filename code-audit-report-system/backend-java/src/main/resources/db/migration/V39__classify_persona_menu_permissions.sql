-- Classify built-in roles into security, developer, and requirement personas.

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '我的漏洞', 'vulnerabilities-my', '/vulnerabilities/my', NULL, 2, 'Assignment'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'vulnerabilities-my');

UPDATE permissions
SET name = '我的漏洞',
    path = '/vulnerabilities/my',
    parent_code = NULL,
    icon = 'Assignment'
WHERE code = 'vulnerabilities-my';

UPDATE roles
SET name = '安全审计人员',
    description = '负责漏洞治理、代码审计、需求安全评审与审计报告',
    capability = 'auditor',
    builtin = 1
WHERE code = 'code_auditor';

UPDATE roles
SET name = '安全测试人员',
    description = '负责漏洞治理、安全测试、需求安全评审与审计报告',
    capability = 'auditor',
    builtin = 1
WHERE code = 'penetration_tester';

UPDATE roles
SET name = '开发人员',
    description = '处理分配给自己的漏洞并参与整改协作',
    capability = 'developer',
    builtin = 1
WHERE code = 'developer';

UPDATE roles
SET name = '需求人员',
    description = '发起需求评审、查看安全设计要求并跟踪审计进度',
    capability = 'user',
    builtin = 1
WHERE code = 'user';

-- Security personnel receive vulnerability governance, audit, requirement, asset, and collaboration menus.
INSERT INTO role_permissions (role, permission_id, created_at)
SELECT r.code, p.id, NOW()
FROM roles r
JOIN permissions p ON p.code IN (
    'dashboard',
    'vulnerabilities', 'vulnerabilities-import', 'vulnerabilities-export',
    'vulnerability-approvals',
    'projects', 'security-audit-tasks', 'reports', 'reports-export',
    'requirements', 'security-designs',
    'systems', 'systems-list', 'business-lines',
    'tasks', 'files', 'profile'
)
WHERE r.code IN ('code_auditor', 'penetration_tester')
  AND NOT EXISTS (
      SELECT 1
      FROM role_permissions rp
      WHERE rp.role = r.code AND rp.permission_id = p.id
  );

-- Developers focus on assigned vulnerabilities and remediation collaboration.
INSERT INTO role_permissions (role, permission_id, created_at)
SELECT r.code, p.id, NOW()
FROM roles r
JOIN permissions p ON p.code IN (
    'dashboard', 'vulnerabilities-my', 'tasks', 'files', 'profile'
)
WHERE r.code = 'developer'
  AND NOT EXISTS (
      SELECT 1
      FROM role_permissions rp
      WHERE rp.role = r.code AND rp.permission_id = p.id
  );

-- Requirement personnel initiate reviews and follow security design/audit progress.
INSERT INTO role_permissions (role, permission_id, created_at)
SELECT r.code, p.id, NOW()
FROM roles r
JOIN permissions p ON p.code IN (
    'dashboard',
    'requirements', 'security-designs', 'security-audit-tasks',
    'projects', 'systems', 'systems-list',
    'tasks', 'files', 'profile'
)
WHERE r.code = 'user'
  AND NOT EXISTS (
      SELECT 1
      FROM role_permissions rp
      WHERE rp.role = r.code AND rp.permission_id = p.id
  );

-- Existing users store menu permissions independently, so backfill the same persona baselines.
INSERT INTO user_permissions (user_id, permission_id, created_at)
SELECT u.id, p.id, NOW()
FROM users u
JOIN permissions p ON p.code IN (
    'dashboard',
    'vulnerabilities', 'vulnerabilities-import', 'vulnerabilities-export',
    'vulnerability-approvals',
    'projects', 'security-audit-tasks', 'reports', 'reports-export',
    'requirements', 'security-designs',
    'systems', 'systems-list', 'business-lines',
    'tasks', 'files', 'profile'
)
WHERE u.role IN ('code_auditor', 'penetration_tester')
  AND NOT EXISTS (
      SELECT 1
      FROM user_permissions up
      WHERE up.user_id = u.id AND up.permission_id = p.id
  );

INSERT INTO user_permissions (user_id, permission_id, created_at)
SELECT u.id, p.id, NOW()
FROM users u
JOIN permissions p ON p.code IN (
    'dashboard', 'vulnerabilities-my', 'tasks', 'files', 'profile'
)
WHERE u.role = 'developer'
  AND NOT EXISTS (
      SELECT 1
      FROM user_permissions up
      WHERE up.user_id = u.id AND up.permission_id = p.id
  );

INSERT INTO user_permissions (user_id, permission_id, created_at)
SELECT u.id, p.id, NOW()
FROM users u
JOIN permissions p ON p.code IN (
    'dashboard',
    'requirements', 'security-designs', 'security-audit-tasks',
    'projects', 'systems', 'systems-list',
    'tasks', 'files', 'profile'
)
WHERE u.role = 'user'
  AND NOT EXISTS (
      SELECT 1
      FROM user_permissions up
      WHERE up.user_id = u.id AND up.permission_id = p.id
  );
