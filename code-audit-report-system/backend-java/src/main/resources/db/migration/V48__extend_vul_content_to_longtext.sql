-- Expand vulnerability rich-text fields beyond VARCHAR(255) / TEXT limits.
-- Required for production where spring.jpa.hibernate.ddl-auto=validate
-- (apply this script before deploying the matching application version).
ALTER TABLE `vulnerabilities`
    MODIFY COLUMN `vul_content` LONGTEXT NULL COMMENT '漏洞内容（测试过程/PoC）',
    MODIFY COLUMN `retest_content` LONGTEXT NULL COMMENT '复测过程内容';
