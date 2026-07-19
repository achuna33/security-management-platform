-- Align UI terminology with AICodeaudit: 业务线（部门） → 战队
UPDATE permissions
SET name = '战队管理'
WHERE code = 'business-lines';
