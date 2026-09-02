CREATE TABLE IF NOT EXISTS data_scope_assignments (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    subject_type VARCHAR(20) NOT NULL,
    subject_code VARCHAR(100) NOT NULL,
    scope_type VARCHAR(30) NOT NULL,
    scope_value VARCHAR(255) NOT NULL DEFAULT '',
    effect VARCHAR(10) NOT NULL DEFAULT 'ALLOW',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NULL,
    UNIQUE KEY uk_scope_assignment (subject_type, subject_code, scope_type, scope_value, effect),
    KEY idx_data_scope_subject (subject_type, subject_code, effect),
    KEY idx_data_scope_type_value (scope_type, scope_value)
);
