-- Align with AICodeaudit system info: whether the system faces the public internet
SET @col_exists := (
    SELECT COUNT(*)
    FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'systems'
      AND COLUMN_NAME = 'internet_facing'
);

SET @ddl := IF(
    @col_exists = 0,
    'ALTER TABLE systems ADD COLUMN internet_facing TINYINT(1) NOT NULL DEFAULT 0 COMMENT ''是否面向互联网'' AFTER test_info',
    'SELECT 1'
);

PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
