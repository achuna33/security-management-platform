-- P2: operation audit logs and lightweight template version metadata.
CREATE TABLE IF NOT EXISTS `operation_audit_logs` (
    `id` BIGINT NOT NULL AUTO_INCREMENT,
    `module` VARCHAR(64) NOT NULL,
    `action` VARCHAR(64) NOT NULL,
    `target_type` VARCHAR(64) NULL,
    `target_id` VARCHAR(128) NULL,
    `operator_id` BIGINT NULL,
    `operator_name` VARCHAR(128) NULL,
    `detail` TEXT NULL,
    `created_at` DATETIME NOT NULL,
    PRIMARY KEY (`id`),
    INDEX `idx_operation_audit_logs_created_at` (`created_at`),
    INDEX `idx_operation_audit_logs_module_action` (`module`, `action`)
);

ALTER TABLE `templates`
    MODIFY COLUMN `content` TEXT NULL,
    ADD COLUMN `version_no` INT NOT NULL DEFAULT 1,
    ADD COLUMN `status` VARCHAR(32) NOT NULL DEFAULT 'draft';
