-- Move business line menu under 业务系统管理 (systems)
UPDATE permissions
SET parent_code = 'systems',
    path = '/systems/business-lines',
    order_num = 2
WHERE code = 'business-lines';

DELETE FROM permissions WHERE code = 'business-line-management';

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '技术系统管理', 'systems-list', '/systems', 'systems', 1, 'Domain'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'systems-list');

UPDATE permissions SET parent_code = 'systems', order_num = 1 WHERE code = 'systems-list';
