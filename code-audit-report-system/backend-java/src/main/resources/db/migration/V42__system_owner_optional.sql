-- Allow systems to be registered before an owner is confirmed.
SET @col_exists := (
    SELECT COUNT(*)
    FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'systems'
      AND COLUMN_NAME = 'system_owner'
);

SET @ddl := IF(
    @col_exists = 1,
    'ALTER TABLE systems MODIFY COLUMN system_owner VARCHAR(255) NULL',
    'SELECT 1'
);

PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
