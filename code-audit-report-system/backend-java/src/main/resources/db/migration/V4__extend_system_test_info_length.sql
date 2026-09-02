-- Ensure systems.test_info supports longer content.
-- This is required for production where ddl-auto=none.
ALTER TABLE `systems`
    MODIFY COLUMN `test_info` VARCHAR(600) NULL;
