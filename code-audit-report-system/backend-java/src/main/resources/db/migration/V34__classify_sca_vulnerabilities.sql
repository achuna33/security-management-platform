-- 将已同步但仍归在「代码审计」下的 SCA 记录迁移到独立分类。
UPDATE vulnerabilities
SET discovery_type = 'SCA 组件漏洞'
WHERE source_scanner = 'AICodeaudit-SCA'
   OR type IN ('SCA组件漏洞', 'SCA 组件漏洞');

