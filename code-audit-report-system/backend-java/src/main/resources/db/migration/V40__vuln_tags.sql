-- 漏洞标签字典与多对多关联

CREATE TABLE IF NOT EXISTS vuln_tags (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(64) NOT NULL COMMENT '标签名称',
    color VARCHAR(32) NULL DEFAULT 'blue' COMMENT '展示颜色（Ant Design Tag color）',
    description VARCHAR(500) NULL,
    sort_order INT DEFAULT 0,
    enabled TINYINT(1) DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_vuln_tag_name (name),
    INDEX idx_vuln_tag_enabled (enabled),
    INDEX idx_vuln_tag_sort (sort_order)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='漏洞标签';

CREATE TABLE IF NOT EXISTS vulnerability_tags (
    vulnerability_id BIGINT NOT NULL,
    tag_id BIGINT NOT NULL,
    PRIMARY KEY (vulnerability_id, tag_id),
    CONSTRAINT fk_vuln_tag_vuln FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    CONSTRAINT fk_vuln_tag_tag FOREIGN KEY (tag_id) REFERENCES vuln_tags(id) ON DELETE CASCADE,
    INDEX idx_vuln_tag_tag_id (tag_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='漏洞-标签关联';

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '漏洞标签', 'vuln-tags', '/system/vuln-tags', 'system', 8, 'LocalOffer'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'vuln-tags');

-- 安全人员默认具备标签管理权限
INSERT INTO role_permissions (role, permission_id, created_at)
SELECT r.code, p.id, NOW()
FROM roles r
JOIN permissions p ON p.code = 'vuln-tags'
WHERE r.code IN ('code_auditor', 'penetration_tester')
  AND NOT EXISTS (
      SELECT 1
      FROM role_permissions rp
      WHERE rp.role = r.code AND rp.permission_id = p.id
  );

INSERT INTO user_permissions (user_id, permission_id, created_at)
SELECT u.id, p.id, NOW()
FROM users u
JOIN permissions p ON p.code = 'vuln-tags'
WHERE u.role IN ('code_auditor', 'penetration_tester', 'super_admin')
  AND NOT EXISTS (
      SELECT 1
      FROM user_permissions up
      WHERE up.user_id = u.id AND up.permission_id = p.id
  );
