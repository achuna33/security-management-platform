CREATE TABLE IF NOT EXISTS sla_policies (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    severity VARCHAR(32) NOT NULL,
    fix_days INT NOT NULL,
    enabled TINYINT(1) NOT NULL DEFAULT 1,
    created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_sla_policies_severity (severity)
);

INSERT INTO sla_policies (severity, fix_days, enabled) VALUES
('严重', 3, 1),
('高危', 7, 1),
('高', 7, 1),
('中危', 30, 1),
('低危', 90, 1);

ALTER TABLE vulnerabilities ADD COLUMN project_id BIGINT NULL;
CREATE INDEX idx_vulnerabilities_project_id ON vulnerabilities(project_id);
