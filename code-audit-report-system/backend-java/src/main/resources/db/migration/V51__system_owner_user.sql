-- Bind system owners to active user accounts while preserving the legacy name field.
SET @col_exists := (
    SELECT COUNT(*)
    FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'systems'
      AND COLUMN_NAME = 'system_owner_user_id'
);

SET @ddl := IF(
    @col_exists = 0,
    'ALTER TABLE systems ADD COLUMN system_owner_user_id BIGINT NULL COMMENT ''系统负责人账号'' AFTER system_owner',
    'SELECT 1'
);
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @idx_exists := (
    SELECT COUNT(*)
    FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'systems'
      AND INDEX_NAME = 'idx_system_owner_user'
);

SET @ddl := IF(
    @idx_exists = 0,
    'CREATE INDEX idx_system_owner_user ON systems (system_owner_user_id)',
    'SELECT 1'
);
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @fk_exists := (
    SELECT COUNT(*)
    FROM information_schema.REFERENTIAL_CONSTRAINTS
    WHERE CONSTRAINT_SCHEMA = DATABASE()
      AND CONSTRAINT_NAME = 'fk_system_owner_user'
);

SET @ddl := IF(
    @fk_exists = 0,
    'ALTER TABLE systems ADD CONSTRAINT fk_system_owner_user FOREIGN KEY (system_owner_user_id) REFERENCES users(id) ON DELETE SET NULL',
    'SELECT 1'
);
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- Backfill only unambiguous legacy name matches. Existing text is retained.
UPDATE systems s
INNER JOIN users u ON u.username = s.system_owner
SET s.system_owner_user_id = u.id
WHERE s.system_owner_user_id IS NULL
  AND s.system_owner IS NOT NULL
  AND TRIM(s.system_owner) <> ''
  AND u.status = 'active'
  AND NOT EXISTS (
      SELECT 1
      FROM users u2
      WHERE u2.username = s.system_owner
        AND u2.id <> u.id
  );

SET @col_exists := (
    SELECT COUNT(*)
    FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'vulnerabilities'
      AND COLUMN_NAME = 'system_owner_user_id'
);

SET @ddl := IF(
    @col_exists = 0,
    'ALTER TABLE vulnerabilities ADD COLUMN system_owner_user_id BIGINT NULL COMMENT ''系统负责人账号'' AFTER assignee_id',
    'SELECT 1'
);
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @idx_exists := (
    SELECT COUNT(*)
    FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'vulnerabilities'
      AND INDEX_NAME = 'idx_vulnerabilities_system_owner_user'
);

SET @ddl := IF(
    @idx_exists = 0,
    'CREATE INDEX idx_vulnerabilities_system_owner_user ON vulnerabilities (system_owner_user_id)',
    'SELECT 1'
);
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @fk_exists := (
    SELECT COUNT(*)
    FROM information_schema.REFERENTIAL_CONSTRAINTS
    WHERE CONSTRAINT_SCHEMA = DATABASE()
      AND CONSTRAINT_NAME = 'fk_vulnerabilities_system_owner_user'
);

SET @ddl := IF(
    @fk_exists = 0,
    'ALTER TABLE vulnerabilities ADD CONSTRAINT fk_vulnerabilities_system_owner_user FOREIGN KEY (system_owner_user_id) REFERENCES users(id) ON DELETE SET NULL',
    'SELECT 1'
);
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

UPDATE vulnerabilities v
INNER JOIN systems s ON s.system_name = v.system_name
SET v.system_owner_user_id = s.system_owner_user_id
WHERE v.system_owner_user_id IS NULL
  AND s.system_owner_user_id IS NOT NULL;
