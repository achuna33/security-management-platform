-- 需求评审勾选安全设计后，为安全人员自动创建的安全审计/测试任务
CREATE TABLE IF NOT EXISTS security_audit_tasks (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    requirement_id BIGINT NOT NULL COMMENT '关联需求ID，每个需求最多一条任务',
    requirement_name VARCHAR(255) NULL,
    project_id BIGINT NULL,
    project_name VARCHAR(255) NULL,
    system_id BIGINT NULL,
    system_name VARCHAR(255) NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT NULL COMMENT '任务说明，含勾选的安全设计与测试方案摘要',
    selected_design_ids JSON NULL COMMENT '勾选的安全设计ID列表',
    selected_design_names TEXT NULL COMMENT '勾选的安全设计名称摘要',
    status VARCHAR(32) NOT NULL DEFAULT 'pending' COMMENT 'pending/in_progress/completed/cancelled',
    assignee_id BIGINT NULL COMMENT '指派的安全人员',
    assignee_name VARCHAR(100) NULL,
    created_by_id BIGINT NULL,
    created_by_name VARCHAR(100) NULL,
    result_notes TEXT NULL COMMENT '审计/测试结论',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_sat_requirement (requirement_id),
    INDEX idx_sat_status (status),
    INDEX idx_sat_assignee (assignee_id),
    INDEX idx_sat_system (system_id),
    INDEX idx_sat_project (project_id),
    CONSTRAINT fk_sat_requirement FOREIGN KEY (requirement_id) REFERENCES requirements(id) ON DELETE CASCADE,
    CONSTRAINT fk_sat_assignee FOREIGN KEY (assignee_id) REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT fk_sat_created_by FOREIGN KEY (created_by_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='安全审计任务（需求评审触发）';

INSERT INTO permissions (name, code, path, parent_code, order_num, icon)
SELECT '安全审计任务', 'security-audit-tasks', '/security-audit-tasks', NULL, 8, 'Assignment'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE code = 'security-audit-tasks');

-- 为代码审计、渗透测试角色补充默认权限（若角色权限已初始化）
INSERT INTO role_permissions (role, permission_id, created_at)
SELECT 'code_auditor', p.id, NOW()
FROM permissions p
WHERE p.code = 'security-audit-tasks'
  AND EXISTS (SELECT 1 FROM role_permissions WHERE role = 'code_auditor')
  AND NOT EXISTS (
      SELECT 1 FROM role_permissions rp
      WHERE rp.role = 'code_auditor' AND rp.permission_id = p.id
  );

INSERT INTO role_permissions (role, permission_id, created_at)
SELECT 'penetration_tester', p.id, NOW()
FROM permissions p
WHERE p.code = 'security-audit-tasks'
  AND EXISTS (SELECT 1 FROM role_permissions WHERE role = 'penetration_tester')
  AND NOT EXISTS (
      SELECT 1 FROM role_permissions rp
      WHERE rp.role = 'penetration_tester' AND rp.permission_id = p.id
  );
