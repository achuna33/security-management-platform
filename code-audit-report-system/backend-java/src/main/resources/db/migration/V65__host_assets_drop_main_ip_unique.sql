-- Drop leftover UNIQUE constraints on host_assets.main_ip.
-- Hibernate previously created UK_qbf59acytas4c4rqob8ydrsrk (unique on main_ip alone).
-- Import match key is (main_ip + sub_system_name), so the same IP must be allowed multiple times.

SET @idx_exists := (
    SELECT COUNT(*)
    FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'host_assets'
      AND INDEX_NAME = 'UK_qbf59acytas4c4rqob8ydrsrk'
);
SET @ddl := IF(
    @idx_exists > 0,
    'ALTER TABLE host_assets DROP INDEX UK_qbf59acytas4c4rqob8ydrsrk',
    'SELECT 1'
);
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @idx_exists := (
    SELECT COUNT(*)
    FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'host_assets'
      AND INDEX_NAME = 'uk_host_assets_main_ip'
);
SET @ddl := IF(
    @idx_exists > 0,
    'ALTER TABLE host_assets DROP INDEX uk_host_assets_main_ip',
    'SELECT 1'
);
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @idx_exists := (
    SELECT COUNT(*)
    FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'host_assets'
      AND INDEX_NAME = 'uk_host_assets_main_ip_sub_system_name'
);
SET @ddl := IF(
    @idx_exists > 0,
    'ALTER TABLE host_assets DROP INDEX uk_host_assets_main_ip_sub_system_name',
    'SELECT 1'
);
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- Keep non-unique lookup indexes.
SET @idx_exists := (
    SELECT COUNT(*)
    FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'host_assets'
      AND INDEX_NAME = 'idx_host_assets_main_ip'
);
SET @ddl := IF(
    @idx_exists = 0,
    'ALTER TABLE host_assets ADD INDEX idx_host_assets_main_ip (main_ip)',
    'SELECT 1'
);
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @idx_exists := (
    SELECT COUNT(*)
    FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'host_assets'
      AND INDEX_NAME = 'idx_host_assets_main_ip_sub_system_name'
);
SET @ddl := IF(
    @idx_exists = 0,
    'ALTER TABLE host_assets ADD INDEX idx_host_assets_main_ip_sub_system_name (main_ip, sub_system_name)',
    'SELECT 1'
);
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
