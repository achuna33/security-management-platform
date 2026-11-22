-- V6：项目授权政策包（authorization-policy-pack/1，方案 §5.4）。
-- 运行时由 ddl-auto=update 建表；本文件为版本化记录（spring.flyway.enabled=false）。
-- 每次上传插入新行并停用旧行，历史行即审计日志（who/when/digest 不可变）。
CREATE TABLE IF NOT EXISTS `authorization_policy_pack` (
    `id` BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    `project_id` BIGINT NOT NULL,
    `policy_id` VARCHAR(128) NOT NULL,
    `policy_version` VARCHAR(64) NOT NULL,
    `environment` VARCHAR(16) NOT NULL COMMENT 'PROD / STAGING / TEST',
    `approver` VARCHAR(128) NOT NULL,
    `approved_at` VARCHAR(64) NOT NULL,
    `pack_json` LONGTEXT NOT NULL,
    `pack_digest` VARCHAR(128) NOT NULL,
    `active` BIT(1) NOT NULL,
    `created_by` VARCHAR(128),
    `created_at` DATETIME NOT NULL,
    KEY `idx_authz_policy_project` (`project_id`, `id`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;
