-- 审计项目与应用系统建立外键绑定（1:1）
ALTER TABLE projects
    ADD COLUMN system_id BIGINT NULL COMMENT '关联的应用系统 ID';

UPDATE projects p
    INNER JOIN systems s ON p.name = s.system_name
SET p.system_id = s.id
WHERE p.system_id IS NULL;

CREATE INDEX idx_projects_system_id ON projects (system_id);

ALTER TABLE projects
    ADD CONSTRAINT fk_projects_system_id
        FOREIGN KEY (system_id) REFERENCES systems (id)
        ON DELETE SET NULL;
