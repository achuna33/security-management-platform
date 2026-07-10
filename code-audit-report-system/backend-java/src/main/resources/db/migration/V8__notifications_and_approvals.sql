-- In-app notifications
CREATE TABLE IF NOT EXISTS notifications (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    type VARCHAR(64) NOT NULL COMMENT 'overdue/due_soon/approval_pending/approval_result/assigned',
    title VARCHAR(255) NOT NULL,
    content TEXT NULL,
    related_type VARCHAR(64) NULL COMMENT 'vulnerability/approval',
    related_id BIGINT NULL,
    is_read TINYINT(1) DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_notif_user_read (user_id, is_read),
    INDEX idx_notif_created (created_at),
    CONSTRAINT fk_notif_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='站内通知';

-- Ignore/defer approval requests
CREATE TABLE IF NOT EXISTS vulnerability_approval_requests (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    vulnerability_id BIGINT NOT NULL,
    request_type VARCHAR(32) NOT NULL COMMENT 'ignore/defer',
    reason TEXT NOT NULL,
    defer_until VARCHAR(32) NULL COMMENT '延期至日期，中文格式',
    status VARCHAR(32) DEFAULT 'pending' COMMENT 'pending/approved/rejected',
    requested_by BIGINT NOT NULL,
    reviewed_by BIGINT NULL,
    review_comment TEXT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    reviewed_at DATETIME NULL,
    INDEX idx_var_vuln (vulnerability_id),
    INDEX idx_var_status (status),
    CONSTRAINT fk_var_vuln FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    CONSTRAINT fk_var_requester FOREIGN KEY (requested_by) REFERENCES users(id),
    CONSTRAINT fk_var_reviewer FOREIGN KEY (reviewed_by) REFERENCES users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='漏洞忽略/延期审批';

ALTER TABLE vulnerabilities ADD COLUMN ignore_reason TEXT NULL;
