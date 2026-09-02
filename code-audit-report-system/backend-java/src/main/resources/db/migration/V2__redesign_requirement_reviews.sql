-- 由于requirement_reviews表被其他表外键引用，需要先删除相关约束
-- 临时禁用外键检查
SET FOREIGN_KEY_CHECKS = 0;

-- 删除可能存在的旧表
DROP TABLE IF EXISTS requirement_reviews;

-- 创建新的requirement_reviews表，requirement_id为唯一键
CREATE TABLE requirement_reviews (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    requirement_id BIGINT NOT NULL UNIQUE COMMENT '关联的需求ID，唯一约束防止重复评审',
    project_id BIGINT NULL COMMENT '关联的项目ID',
    system_id BIGINT NULL COMMENT '关联的系统ID',
    selected_items JSON COMMENT '勾选的评审项ID列表，存储为JSON数组',
    selected_subcategories JSON COMMENT '勾选的二级分类列表，存储为JSON数组',
    review_status VARCHAR(50) NOT NULL DEFAULT 'in_progress' COMMENT '评审状态：in_progress进行中, completed已完成',
    review_comments TEXT COMMENT '评审意见/结论',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    -- 添加索引优化查询性能
    INDEX idx_requirement_id (requirement_id),
    INDEX idx_review_status (review_status),
    INDEX idx_project_id (project_id),
    INDEX idx_system_id (system_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='需求评审记录表';

-- 重新启用外键检查
SET FOREIGN_KEY_CHECKS = 1;
