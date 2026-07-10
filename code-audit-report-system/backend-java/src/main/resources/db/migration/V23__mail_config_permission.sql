INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '邮件通知', 'mail-config', '/system/mail-config', 'system', 5, 'Email'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'mail-config');

UPDATE permissions SET order_num = 6 WHERE code = 'logs';
UPDATE permissions SET order_num = 7 WHERE code = 'profile';
