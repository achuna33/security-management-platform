CREATE TABLE IF NOT EXISTS system_mappings (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    sast_system_id BIGINT NOT NULL COMMENT 'SAST 系统 ID',
    vuln_ops_system_id BIGINT NULL COMMENT '漏洞运营系统 ID',
    sast_system_name VARCHAR(255) NOT NULL COMMENT 'SAST 系统名称快照',
    sast_business_line VARCHAR(255) NULL COMMENT 'SAST 业务线快照',
    sast_system_owner VARCHAR(100) NULL COMMENT 'SAST 负责人快照',
    match_score INT NULL COMMENT '自动匹配得分 0-100',
    match_basis VARCHAR(64) NULL COMMENT '匹配依据',
    status VARCHAR(32) NOT NULL DEFAULT 'pending' COMMENT 'pending|confirmed|conflict|disabled',
    sync_enabled BOOLEAN NOT NULL DEFAULT TRUE COMMENT '是否自动同步',
    last_sync_at TIMESTAMP NULL COMMENT '最近同步时间',
    last_sync_error TEXT NULL COMMENT '最近同步错误',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_sm_sast_system (sast_system_id),
    INDEX idx_sm_status (status),
    INDEX idx_sm_vuln_ops_system (vuln_ops_system_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='SAST 与漏洞运营系统档案映射';

-- 统一漏洞编号（project_findings）
ALTER TABLE project_findings ADD COLUMN IF NOT EXISTS
    vuln_no VARCHAR(32) NULL COMMENT '统一漏洞编号 AVUL-SAST-xxxxxxxx';

ALTER TABLE project_findings ADD COLUMN IF NOT EXISTS
    vuln_ops_sync_status VARCHAR(24) NULL COMMENT '漏洞运营同步状态 pending|synced|failed|partial';

ALTER TABLE project_findings ADD COLUMN IF NOT EXISTS
    vuln_ops_last_sync_at TIMESTAMP NULL COMMENT '最近一次漏洞运营同步时间';

ALTER TABLE project_findings ADD COLUMN IF NOT EXISTS
    vuln_ops_last_sync_error TEXT NULL COMMENT '最近一次漏洞运营同步错误';

CREATE INDEX idx_audit_tasks_project_status_end_time_id
    ON audit_tasks (project_id, status, end_time, id);

CREATE INDEX idx_audit_tasks_project_status_id
    ON audit_tasks (project_id, status, id);

ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    scan_dependencies BOOLEAN NOT NULL DEFAULT FALSE COMMENT '是否扫描依赖代码';

ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    scan_component_vulnerabilities BOOLEAN NOT NULL DEFAULT FALSE COMMENT '是否扫描组件漏洞';

ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    unzip_file_blacklist TEXT NULL COMMENT '项目级解压黑名单，按行/逗号分隔，与全局 Unzip_file_blackList 合并';
