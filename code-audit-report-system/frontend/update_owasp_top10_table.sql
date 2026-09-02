-- 更新owasp_top10表结构，添加remediation和attackExample字段，以匹配后端模型
ALTER TABLE `audit-report-system`.`owasp_top10`
ADD COLUMN `remediation` TEXT COMMENT '漏洞修复建议' AFTER `prevention_tips`,
ADD COLUMN `attack_example` TEXT COMMENT '攻击示例' AFTER `remediation`;

-- 更新现有数据，将prevention_tips的值复制到remediation字段
UPDATE `audit-report-system`.`owasp_top10`
SET `remediation` = `prevention_tips`
WHERE `remediation` IS NULL;

-- 为新字段添加索引
CREATE INDEX idx_owasp_top10_remediation ON `audit-report-system`.`owasp_top10`(`remediation`(100));