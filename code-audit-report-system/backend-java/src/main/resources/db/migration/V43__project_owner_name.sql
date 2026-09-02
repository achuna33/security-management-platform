-- Project owners are business names and do not have to be platform user accounts.
ALTER TABLE projects
    ADD COLUMN owner_name VARCHAR(255) NULL COMMENT '项目负责人姓名';

UPDATE projects p
    LEFT JOIN users u ON p.owner_id = u.id
    LEFT JOIN systems s ON p.system_id = s.id
SET p.owner_name = COALESCE(NULLIF(TRIM(u.username), ''), NULLIF(TRIM(s.system_owner), ''))
WHERE p.owner_name IS NULL OR TRIM(p.owner_name) = '';
