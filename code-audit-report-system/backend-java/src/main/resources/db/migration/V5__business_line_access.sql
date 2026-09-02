-- Role default business line assignments
CREATE TABLE IF NOT EXISTS role_business_lines (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    role VARCHAR(50) NOT NULL COMMENT 'User role key, e.g. code_auditor',
    business_line VARCHAR(255) NOT NULL COMMENT 'Business line name matching systems.business_line',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_role_business_line (role, business_line),
    INDEX idx_role (role)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Default business lines per role';

-- Per-user GRANT/REVOKE overrides on top of role defaults
CREATE TABLE IF NOT EXISTS user_business_line_overrides (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    business_line VARCHAR(255) NOT NULL,
    override_type VARCHAR(10) NOT NULL COMMENT 'GRANT or REVOKE',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_user_line_type (user_id, business_line, override_type),
    INDEX idx_user_id (user_id),
    CONSTRAINT fk_ublo_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='User business line overrides';
