CREATE TABLE IF NOT EXISTS business_lines (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(255) NOT NULL COMMENT '业务线或部门名称',
    type VARCHAR(32) NOT NULL DEFAULT 'business_line' COMMENT 'business_line/department',
    parent_id BIGINT NULL COMMENT '部门所属业务线',
    description VARCHAR(500) NULL,
    sort_order INT DEFAULT 0,
    enabled TINYINT(1) DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_business_line_name (name),
    INDEX idx_bl_type (type),
    INDEX idx_bl_parent (parent_id),
    CONSTRAINT fk_bl_parent FOREIGN KEY (parent_id) REFERENCES business_lines(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='业务线/部门';

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '业务线/部门管理', 'business-lines', '/systems/business-lines', 'systems', 2, 'Business'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'business-lines');
