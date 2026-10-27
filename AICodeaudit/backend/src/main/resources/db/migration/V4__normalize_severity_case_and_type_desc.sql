-- V4：severity 大小写归一 + 漏洞类型字典描述回填（功能测试 BUG 修复 B2/B4）
-- 背景：多引擎入库历史上大小写混存（vulnerabilities 同时存在 "HIGH" 与 "low"，
-- project_findings 存在 "low"/"informational"/"MODERATE"），前端按大小写敏感 key
-- 统计时高危/中危恒为 0、行标签错乱。权威口径为大写枚举（见后端 FindingSeverity）。
-- 注意：列排序规则为 *_ci，普通 <> 比较大小写不敏感恒为假，必须 BINARY 比较才能命中。
-- 幂等：重复执行第二遍命中 0 行。down：无需（单向上限归一，无信息损失——
-- UPPER 不改变语义，MODERATE→MEDIUM 为 NVD/CVSS 同义词折叠）。
UPDATE vulnerabilities
SET severity = UPPER(severity)
WHERE severity IS NOT NULL AND CAST(severity AS BINARY) <> CAST(UPPER(severity) AS BINARY);

UPDATE vulnerabilities
SET severity = 'MEDIUM'
WHERE severity = 'MODERATE';

UPDATE project_findings
SET severity = UPPER(severity)
WHERE severity IS NOT NULL AND CAST(severity AS BINARY) <> CAST(UPPER(severity) AS BINARY);

UPDATE project_findings
SET severity = 'MEDIUM'
WHERE severity = 'MODERATE';

UPDATE sast_rules
SET severity = UPPER(severity)
WHERE severity IS NOT NULL AND CAST(severity AS BINARY) <> CAST(UPPER(severity) AS BINARY);

-- 漏洞类型字典（B4）：历史种子存在「中文名入 type_name、描述为空」的行，
-- 页面约定「名称存权威码、描述为中文展示名」——描述回填名称，消除空描述展示。
UPDATE vulnerability_types
SET type_description = type_name
WHERE (type_description IS NULL OR type_description = '')
  AND type_name IS NOT NULL AND type_name <> '';

-- difyCalls→llmCalls 改名的历史残留（B3）：代码层已无 difyCalls 字段，但
-- 存量 ai_audit_result JSON 内同时写了两者且值相同——剥除冗余 difyCalls 键
-- （仅匹配 llmCalls 已并存场景的 ,\"difyCalls\":N 片段；幂等）。
UPDATE vulnerabilities
SET ai_audit_result = REGEXP_REPLACE(ai_audit_result, ',"difyCalls":[0-9]+', '')
WHERE ai_audit_result LIKE '%difyCalls%' AND ai_audit_result LIKE '%llmCalls%';

UPDATE project_findings
SET ai_audit_result = REGEXP_REPLACE(ai_audit_result, ',"difyCalls":[0-9]+', '')
WHERE ai_audit_result LIKE '%difyCalls%' AND ai_audit_result LIKE '%llmCalls%';
