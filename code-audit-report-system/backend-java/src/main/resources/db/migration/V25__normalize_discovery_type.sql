-- 发现类型统一为「代码审计」或「渗透测试」
UPDATE vulnerabilities
SET discovery_type = '代码审计'
WHERE discovery_type IS NULL
   OR discovery_type = ''
   OR discovery_type NOT IN ('代码审计', '渗透测试');
