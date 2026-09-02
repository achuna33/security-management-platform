-- Align stored permission codes with the frontend menu tree.

UPDATE permissions
SET code = 'vulnerability-approvals',
    name = '漏洞审批',
    icon = 'Approval',
    order_num = 3
WHERE path = '/vulnerability-approvals';

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '漏洞审批', 'vulnerability-approvals', '/vulnerability-approvals', NULL, 3, 'Approval'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'vulnerability-approvals');

UPDATE permissions
SET code = 'systems-list',
    name = '应用系统列表',
    parent_code = 'systems',
    order_num = 1,
    icon = 'Domain'
WHERE path = '/systems' AND parent_code = 'systems';

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '应用系统列表', 'systems-list', '/systems', 'systems', 1, 'Domain'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'systems-list');

UPDATE permissions
SET code = 'business-lines',
    name = '战队管理',
    parent_code = 'systems',
    order_num = 2,
    icon = 'Business'
WHERE path = '/systems/business-lines';

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '战队管理', 'business-lines', '/systems/business-lines', 'systems', 2, 'Business'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'business-lines');

UPDATE permissions
SET code = 'sla-policies',
    name = 'SLA 策略',
    parent_code = 'system',
    order_num = 2,
    icon = 'Schedule'
WHERE path = '/system/sla-policies';

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT 'SLA 策略', 'sla-policies', '/system/sla-policies', 'system', 2, 'Schedule'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'sla-policies');

-- Existing role/user mappings survive UPDATEs because they reference permission IDs.
-- If a leaf permission did not exist before, grant approval access to the built-in security roles.
INSERT INTO role_permissions (role, permission_id, created_at)
SELECT roles.role, p.id, NOW()
FROM (
    SELECT 'code_auditor' AS role
    UNION ALL
    SELECT 'penetration_tester' AS role
) roles
JOIN permissions p ON p.code = 'vulnerability-approvals'
WHERE NOT EXISTS (
    SELECT 1
    FROM role_permissions rp
    WHERE rp.role = roles.role AND rp.permission_id = p.id
);

INSERT INTO user_permissions (user_id, permission_id, created_at)
SELECT u.id, p.id, NOW()
FROM users u
JOIN permissions p ON p.code = 'vulnerability-approvals'
WHERE u.role IN ('code_auditor', 'penetration_tester')
  AND NOT EXISTS (
      SELECT 1
      FROM user_permissions up
      WHERE up.user_id = u.id AND up.permission_id = p.id
  );
