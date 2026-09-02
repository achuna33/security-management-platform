-- 前端安全设计（Web / App / 小程序）
CREATE TABLE IF NOT EXISTS frontend_security_designs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    application_type VARCHAR(32) NOT NULL COMMENT 'WEB/APP/MINI_PROGRAM',
    category VARCHAR(100) NOT NULL COMMENT '检查分类',
    design_point VARCHAR(255) NOT NULL COMMENT '设计要点',
    definition TEXT NULL COMMENT '定义',
    design_goal TEXT NULL COMMENT '设计目标',
    design_details TEXT NULL COMMENT '设计细则',
    implementation_steps TEXT NULL COMMENT '执行步骤',
    implementation_mode VARCHAR(32) NULL COMMENT 'SELF_DEVELOPED/PROCURED',
    guide_updated_at DATE NULL COMMENT '指南更新时间',
    remarks TEXT NULL COMMENT '备注',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_frontend_security_design_type (application_type),
    INDEX idx_frontend_security_design_category (category)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='前端安全设计模板';
