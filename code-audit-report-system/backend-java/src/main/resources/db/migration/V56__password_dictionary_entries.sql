CREATE TABLE IF NOT EXISTS password_dictionary_entries (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  password_value VARCHAR(512) NOT NULL,
  source VARCHAR(32) NOT NULL DEFAULT 'CUSTOM',
  created_by_id BIGINT NULL,
  created_by_name VARCHAR(128) NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uk_password_dictionary_value (password_value),
  INDEX idx_password_dictionary_created_at (created_at),
  INDEX idx_password_dictionary_source (source)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
