-- SLA 测试漏洞需与漏洞管理默认「代码审计」标签一致，否则列表查询不到
UPDATE vulnerabilities
SET discovery_type = '代码审计'
WHERE name = 'SLA邮件测试漏洞'
  AND (discovery_type IS NULL OR discovery_type = '' OR discovery_type = '手动测试');
