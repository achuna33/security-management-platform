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

ALTER TABLE scan_config_templates ADD COLUMN IF NOT EXISTS
    force_git_refresh BOOLEAN NOT NULL DEFAULT TRUE COMMENT '批量 Git 扫描是否每次重新拉取源码';
ALTER TABLE scan_config_templates ADD COLUMN IF NOT EXISTS
    sdk_source_search_enabled BOOLEAN NOT NULL DEFAULT TRUE COMMENT '源码工程跳转定义时是否允许搜索项目内 SDK/JAR 包';
ALTER TABLE scan_config_templates ADD COLUMN IF NOT EXISTS
    ai_audit_confidence_threshold DOUBLE NULL COMMENT 'AI 审计污点可信度准入阈值（应用到项目时兜底 0.5）';
ALTER TABLE scan_config_templates MODIFY COLUMN
    sdk_source_search_enabled BOOLEAN NOT NULL DEFAULT TRUE COMMENT '源码工程跳转定义时是否允许搜索项目内 SDK/JAR 包';
ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    force_git_refresh BOOLEAN NOT NULL DEFAULT TRUE COMMENT 'Git 拉取项目保存时是否强制重新拉取源码';
ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    call_graph_build_status VARCHAR(16) NULL COMMENT '最近一次调用图构建状态：running|success|partial|failed';
ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    call_graph_build_id VARCHAR(128) NULL COMMENT '最近一次全量调用图构建 ID';
ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    call_graph_build_started_at TIMESTAMP NULL COMMENT '最近一次调用图构建开始时间';
ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    call_graph_build_finished_at TIMESTAMP NULL COMMENT '最近一次调用图构建结束时间';
ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    call_graph_build_error TEXT NULL COMMENT '最近一次调用图构建失败或降级原因';
ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    call_graph_cache_metadata_json TEXT NULL COMMENT '调用图语义配置与完整解析统计 JSON';

ALTER TABLE batch_system_scan_jobs ADD COLUMN IF NOT EXISTS
    template_snapshot_json LONGTEXT NULL COMMENT '本次批量作业实际使用的模板快照';

ALTER TABLE users ADD COLUMN IF NOT EXISTS
    role_code VARCHAR(50) NULL COMMENT '动态 RBAC 角色编码';

UPDATE users
SET role_code = CASE LOWER(role)
    WHEN 'super_admin' THEN 'SUPER_ADMIN'
    WHEN 'admin' THEN 'ADMIN'
    ELSE 'USER'
END
WHERE role_code IS NULL OR role_code = '';

ALTER TABLE sast_rules ADD COLUMN IF NOT EXISTS
    language VARCHAR(32) NOT NULL DEFAULT 'java' COMMENT '规则适用语言：java/go/php/all';

UPDATE sast_rules
SET language = 'java'
WHERE language IS NULL OR TRIM(language) = '';

ALTER TABLE sast_rules ADD COLUMN IF NOT EXISTS
    java_deep_source_patterns TEXT NULL COMMENT 'JavaDeep 专用 source patterns，JSON 数组或换行分隔';

ALTER TABLE sast_rules ADD COLUMN IF NOT EXISTS
    java_deep_sink_patterns TEXT NULL COMMENT 'JavaDeep 专用 sink patterns，JSON 数组或换行分隔';

ALTER TABLE sast_rules ADD COLUMN IF NOT EXISTS
    java_deep_sanitizer_patterns TEXT NULL COMMENT 'JavaDeep 专用 sanitizer patterns，JSON 数组或换行分隔';

ALTER TABLE sast_rules ADD COLUMN IF NOT EXISTS
    java_deep_options_json TEXT NULL COMMENT 'JavaDeep 专用 rule options JSON';

ALTER TABLE sast_rules ADD COLUMN IF NOT EXISTS
    method_sink_pattern VARCHAR(2000) NULL COMMENT '默认引擎 Method.logicalId Sink 正则';

ALTER TABLE sast_rules ADD COLUMN IF NOT EXISTS
    source_pattern VARCHAR(2000) NULL COMMENT '规则级 Source 正则';

ALTER TABLE sast_rules ADD COLUMN IF NOT EXISTS
    sanitizer_pattern VARCHAR(2000) NULL COMMENT '规则级 Sanitizer 正则';

ALTER TABLE sast_rules ADD COLUMN IF NOT EXISTS
    source_code_pattern VARCHAR(2000) NULL COMMENT '源码文本检测正则，不作为 Method Sink 执行';

ALTER TABLE sast_rules ADD COLUMN IF NOT EXISTS
    rule_schema_version INT NOT NULL DEFAULT 1 COMMENT '规则语义 Schema 版本';

ALTER TABLE sast_rules MODIFY COLUMN
    pattern VARCHAR(2000) NOT NULL COMMENT '兼容字段：Java规则镜像 method_sink_pattern，其他语言保留检测器规则键';

ALTER TABLE credentials MODIFY COLUMN
    access_key TEXT NULL COMMENT 'HTTP Token 或 SSH 私钥';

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

ALTER TABLE audit_tasks ADD COLUMN IF NOT EXISTS
    artifact_sha256 VARCHAR(64) NULL COMMENT '任务绑定扫描制品 SHA-256 快照';

ALTER TABLE audit_tasks ADD COLUMN IF NOT EXISTS
    artifact_size BIGINT NULL COMMENT '任务绑定扫描制品大小快照';

ALTER TABLE audit_tasks ADD COLUMN IF NOT EXISTS
    branch_name VARCHAR(255) NULL COMMENT '代码分支名称';

ALTER TABLE audit_tasks ADD COLUMN IF NOT EXISTS
    parent_revision VARCHAR(255) NULL COMMENT '当前版本的父提交号';

ALTER TABLE audit_tasks ADD COLUMN IF NOT EXISTS
    parent_task_id BIGINT NULL COMMENT '当前版本对应的父扫描任务 ID';

ALTER TABLE audit_tasks ADD COLUMN IF NOT EXISTS
    scope_fingerprint VARCHAR(64) NULL COMMENT '任务扫描范围指纹';

ALTER TABLE audit_tasks ADD COLUMN IF NOT EXISTS
    error_code VARCHAR(64) NULL COMMENT '任务失败稳定错误码（ErrorCode wire）';

CREATE INDEX idx_audit_tasks_project_branch_status_id
    ON audit_tasks (project_id, branch_name, status, id);

CREATE TABLE IF NOT EXISTS artifact_manifest_cache (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    artifact_sha256 VARCHAR(64) NOT NULL,
    profile_key VARCHAR(64) NOT NULL,
    manifest_payload LONGBLOB NOT NULL,
    entry_count INT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_artifact_manifest_sha_profile (artifact_sha256, profile_key),
    INDEX idx_artifact_manifest_updated_at (updated_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='增量扫描制品 Manifest 持久化缓存';

CREATE TABLE IF NOT EXISTS sbom_documents (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    system_id BIGINT NOT NULL,
    project_id BIGINT NOT NULL,
    project_version VARCHAR(128) NULL,
    audit_task_id BIGINT NOT NULL,
    source_type VARCHAR(32) NOT NULL DEFAULT 'SCAN',
    format_type VARCHAR(32) NOT NULL DEFAULT 'CYCLONEDX_JSON',
    schema_version VARCHAR(16) NOT NULL DEFAULT '1.5',
    artifact_sha256 VARCHAR(64) NULL,
    component_count INT NOT NULL DEFAULT 0,
    vulnerability_count INT NOT NULL DEFAULT 0,
    is_current BOOLEAN NOT NULL DEFAULT FALSE,
    status VARCHAR(24) NOT NULL DEFAULT 'BUILDING',
    raw_bom_json MEDIUMTEXT NULL,
    error_message TEXT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_sbom_document_task (audit_task_id),
    INDEX idx_sbom_doc_project_current (project_id, is_current, status),
    INDEX idx_sbom_doc_system_current (system_id, is_current, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='项目版本 SBOM 快照';

CREATE TABLE IF NOT EXISTS sbom_components (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    sbom_document_id BIGINT NOT NULL,
    system_id BIGINT NOT NULL,
    project_id BIGINT NOT NULL,
    project_name VARCHAR(255) NULL,
    project_version VARCHAR(128) NULL,
    audit_task_id BIGINT NOT NULL,
    ecosystem VARCHAR(32) NOT NULL,
    package_name VARCHAR(255) NOT NULL,
    normalized_name VARCHAR(255) NOT NULL,
    group_name VARCHAR(255) NULL,
    artifact_name VARCHAR(255) NULL,
    version VARCHAR(128) NULL,
    purl VARCHAR(512) NULL,
    scope VARCHAR(32) NULL,
    source_path VARCHAR(1024) NULL,
    direct BOOLEAN NOT NULL DEFAULT TRUE,
    version_resolved BOOLEAN NOT NULL DEFAULT TRUE,
    resolution_confidence VARCHAR(16) NULL,
    resolution_source VARCHAR(32) NULL,
    detected_time TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_sbom_component_document (sbom_document_id),
    INDEX idx_sbom_component_system_search (system_id, ecosystem, normalized_name),
    INDEX idx_sbom_component_project (project_id, project_version),
    INDEX idx_sbom_component_package_version (ecosystem, package_name, version),
    INDEX idx_sbom_component_purl (purl(191))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='SBOM 组件资产明细';

CREATE TABLE IF NOT EXISTS sbom_component_vuln_summary (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    sbom_component_id BIGINT NOT NULL,
    vuln_count INT NOT NULL DEFAULT 0,
    critical_count INT NOT NULL DEFAULT 0,
    high_count INT NOT NULL DEFAULT 0,
    medium_count INT NOT NULL DEFAULT 0,
    low_count INT NOT NULL DEFAULT 0,
    unknown_count INT NOT NULL DEFAULT 0,
    reachable_vuln_count INT NOT NULL DEFAULT 0,
    open_vuln_count INT NOT NULL DEFAULT 0,
    max_cvss_score DOUBLE NULL,
    UNIQUE KEY uk_sbom_summary_component (sbom_component_id),
    INDEX idx_sbom_summary_vuln_count (vuln_count),
    INDEX idx_sbom_summary_severity (critical_count, high_count)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='SBOM 组件漏洞聚合摘要';

ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    scan_dependencies BOOLEAN NOT NULL DEFAULT FALSE COMMENT '旧兼容字段，值由扫描组件漏洞开关派生';

ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    sdk_source_search_enabled BOOLEAN NOT NULL DEFAULT TRUE COMMENT '源码工程跳转定义时是否允许搜索项目内 SDK/JAR 包';
ALTER TABLE project_configs MODIFY COLUMN
    sdk_source_search_enabled BOOLEAN NOT NULL DEFAULT TRUE COMMENT '源码工程跳转定义时是否允许搜索项目内 SDK/JAR 包';

ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    scan_component_vulnerabilities BOOLEAN NOT NULL DEFAULT FALSE COMMENT '是否扫描组件漏洞';

ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    ai_audit_confidence_threshold DOUBLE NOT NULL DEFAULT 0.5 COMMENT 'AI 审计污点可信度准入阈值（默认 0.5=Web 入口基准可信度；旧布尔列 include_unhit_findings_in_ai_audit 已退役不删除）';

ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    security_agent_enabled BOOLEAN NOT NULL DEFAULT FALSE COMMENT '是否启用 Security Agent';

ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    security_agent_auto_run BOOLEAN NOT NULL DEFAULT TRUE COMMENT '扫描完成后是否自动派发 Security Agent';

ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    security_agent_modules VARCHAR(128) NOT NULL DEFAULT 'CONFIG' COMMENT 'AUTHZ,CONFIG,CRYPTO_PRIVACY';

ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    security_agent_run_mode VARCHAR(32) NOT NULL DEFAULT 'STATIC_ONLY' COMMENT 'STATIC_ONLY|STATIC_AI|VERIFY';

ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    security_agent_confidence_threshold DOUBLE NOT NULL DEFAULT 0.75 COMMENT 'Security Agent 入台账可信度阈值';

ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    security_agent_sync_to_vuln_ops BOOLEAN NOT NULL DEFAULT TRUE COMMENT '是否同步 Agent 发现到漏洞运营';

ALTER TABLE project_configs ADD COLUMN IF NOT EXISTS
    unzip_file_blacklist TEXT NULL COMMENT '项目级解压黑名单，按行/逗号分隔，与全局 Unzip_file_blackList 合并';

CREATE TABLE IF NOT EXISTS security_agent_runs (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    project_id BIGINT NOT NULL,
    audit_task_id BIGINT NOT NULL,
    artifact_sha256 VARCHAR(64) NULL,
    modules VARCHAR(128) NOT NULL,
    run_mode VARCHAR(32) NOT NULL,
    trigger_source VARCHAR(64) NULL,
    status VARCHAR(32) NOT NULL,
    progress_percent INT NOT NULL DEFAULT 0,
    finding_count INT NOT NULL DEFAULT 0,
    static_candidate_count INT NOT NULL DEFAULT 0,
    reviewed_candidate_count INT NOT NULL DEFAULT 0,
    rejected_candidate_count INT NOT NULL DEFAULT 0,
    failed_module_count INT NOT NULL DEFAULT 0,
    result_summary TEXT NULL,
    analysis_snapshot_json TEXT NULL,
    error_message TEXT NULL,
    started_at TIMESTAMP NULL,
    completed_at TIMESTAMP NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_security_agent_project_created (project_id, created_at),
    INDEX idx_security_agent_task (audit_task_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='Security Agent 子任务';

CREATE TABLE IF NOT EXISTS security_agent_findings (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    run_id BIGINT NOT NULL,
    project_id BIGINT NOT NULL,
    audit_task_id BIGINT NOT NULL,
    finding_id BIGINT NULL,
    module VARCHAR(32) NOT NULL,
    rule_key VARCHAR(128) NOT NULL,
    rule_version VARCHAR(32) NULL,
    fingerprint VARCHAR(512) NOT NULL,
    title VARCHAR(512) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    file_path VARCHAR(1024) NULL,
    line_number INT NULL,
    confidence DOUBLE NOT NULL,
    verification_status VARCHAR(32) NULL,
    evidence_level VARCHAR(8) NULL,
    review_status VARCHAR(32) NULL,
    review_reason TEXT NULL,
    description TEXT NULL,
    recommendation TEXT NULL,
    evidence_json TEXT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_security_agent_run_fp (run_id, fingerprint),
    INDEX idx_security_agent_finding_project (project_id),
    INDEX idx_security_agent_finding_task (audit_task_id),
    INDEX idx_security_agent_finding_ledger (finding_id),
    INDEX idx_security_agent_finding_review (review_status),
    INDEX idx_security_agent_finding_rule_version (rule_key, rule_version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='Security Agent 证据快照';

ALTER TABLE security_agent_runs ADD COLUMN IF NOT EXISTS
    static_candidate_count INT NOT NULL DEFAULT 0 COMMENT '置信度过滤后的静态候选数';
ALTER TABLE security_agent_runs ADD COLUMN IF NOT EXISTS
    reviewed_candidate_count INT NOT NULL DEFAULT 0 COMMENT 'AI 已明确接受或驳回的候选数';
ALTER TABLE security_agent_runs ADD COLUMN IF NOT EXISTS
    rejected_candidate_count INT NOT NULL DEFAULT 0 COMMENT 'AI 明确驳回的候选数';
ALTER TABLE security_agent_runs ADD COLUMN IF NOT EXISTS
    analysis_snapshot_json TEXT NULL COMMENT '规则、证据、项目和模型配置快照';

ALTER TABLE security_agent_findings ADD COLUMN IF NOT EXISTS
    rule_version VARCHAR(32) NULL COMMENT '规则版本';
ALTER TABLE security_agent_findings ADD COLUMN IF NOT EXISTS
    evidence_level VARCHAR(8) NULL COMMENT 'E0-E4 证据等级';
ALTER TABLE security_agent_findings ADD COLUMN IF NOT EXISTS
    review_status VARCHAR(32) NULL COMMENT 'UNREVIEWED/ACCEPTED/REJECTED/ERROR';
ALTER TABLE security_agent_findings ADD COLUMN IF NOT EXISTS
    review_reason TEXT NULL COMMENT 'AI 或本地复核原因';

CREATE TABLE IF NOT EXISTS security_agent_verify_jobs (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    run_id BIGINT NOT NULL,
    project_id BIGINT NOT NULL,
    audit_task_id BIGINT NOT NULL,
    fingerprint VARCHAR(512) NOT NULL,
    module VARCHAR(32) NOT NULL,
    rule_key VARCHAR(128) NOT NULL,
    rule_version VARCHAR(32) NULL,
    query_key VARCHAR(128) NOT NULL,
    query_version VARCHAR(32) NOT NULL,
    artifact_sha256 VARCHAR(64) NULL,
    file_path VARCHAR(1024) NULL,
    line_number INT NULL,
    status VARCHAR(32) NOT NULL,
    attempt_count INT NOT NULL DEFAULT 0,
    last_error TEXT NULL,
    started_at TIMESTAMP NULL,
    completed_at TIMESTAMP NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_security_agent_verify_job_run (run_id, id),
    INDEX idx_security_agent_verify_job_project (project_id, created_at),
    INDEX idx_security_agent_verify_job_status (status),
    INDEX idx_security_agent_verify_job_fingerprint (fingerprint)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='Security Agent 验证任务账本';

CREATE TABLE IF NOT EXISTS security_agent_verification_results (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    job_id BIGINT NOT NULL,
    run_id BIGINT NOT NULL,
    project_id BIGINT NOT NULL,
    audit_task_id BIGINT NOT NULL,
    fingerprint VARCHAR(512) NOT NULL,
    query_key VARCHAR(128) NOT NULL,
    query_version VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL,
    evidence_level VARCHAR(8) NULL,
    reason_code VARCHAR(128) NULL,
    reason TEXT NULL,
    facts_json TEXT NULL,
    path_json TEXT NULL,
    limitations_json TEXT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_security_agent_verify_result_job (job_id),
    INDEX idx_security_agent_verify_result_run (run_id, id),
    INDEX idx_security_agent_verify_result_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='Security Agent 验证结果快照';

CREATE TABLE IF NOT EXISTS analysis_runs (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    analysis_run_id VARCHAR(128) NOT NULL,
    project_id BIGINT NOT NULL,
    audit_task_id BIGINT NULL,
    revision VARCHAR(255) NULL,
    engine VARCHAR(64) NOT NULL,
    requested_engine VARCHAR(64) NULL,
    effective_engine VARCHAR(64) NULL,
    degraded_reason TEXT NULL,
    profile VARCHAR(32) NULL,
    status VARCHAR(32) NOT NULL,
    completeness_status VARCHAR(32) NULL,
    artifact_sha256 VARCHAR(64) NULL,
    analyzer_version VARCHAR(64) NULL,
    model_pack_version VARCHAR(64) NULL,
    baseline_run_id VARCHAR(128) NULL,
    metrics_json TEXT NULL,
    artifact_refs_json TEXT NULL,
    warnings_json TEXT NULL,
    error_message TEXT NULL,
    started_at TIMESTAMP NULL,
    completed_at TIMESTAMP NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_analysis_runs_run_id (analysis_run_id),
    INDEX idx_analysis_runs_project_created (project_id, created_at),
    INDEX idx_analysis_runs_task (audit_task_id),
    INDEX idx_analysis_runs_engine_status (engine, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='静态分析引擎运行记录';

ALTER TABLE analysis_runs ADD COLUMN IF NOT EXISTS
    completeness_status VARCHAR(32) NULL COMMENT '运行完整性：COMPLETE/PARTIAL/FAILED';

CREATE TABLE IF NOT EXISTS finding_evidence (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    analysis_run_id VARCHAR(128) NOT NULL,
    project_id BIGINT NOT NULL,
    audit_task_id BIGINT NULL,
    vulnerability_id BIGINT NULL,
    finding_fingerprint VARCHAR(512) NULL,
    engine VARCHAR(64) NOT NULL,
    rule_code VARCHAR(128) NULL,
    rule_version VARCHAR(128) NULL,
    engine_version VARCHAR(128) NULL,
    algorithm_version VARCHAR(128) NULL,
    proof_status VARCHAR(32) NULL,
    confidence_score DOUBLE NULL,
    degradation_reason TEXT NULL,
    evidence_json MEDIUMTEXT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_finding_evidence_run (analysis_run_id),
    INDEX idx_finding_evidence_vulnerability (vulnerability_id),
    INDEX idx_finding_evidence_fingerprint (finding_fingerprint)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='漏洞统一证据路径';

CREATE TABLE IF NOT EXISTS vulnerability_audit_paths (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    vulnerability_id BIGINT NOT NULL,
    project_id BIGINT NOT NULL,
    audit_task_id BIGINT NULL,
    path_index INT NOT NULL,
    path_key_hash VARCHAR(64) NOT NULL,
    path_key TEXT NULL,
    relationship TEXT NULL,
    call_graph_json TEXT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'pending',
    ai_audit_result TEXT NULL,
    ai_audit_conclusion TEXT NULL,
    ai_audit_model_audit VARCHAR(255) NULL,
    ai_audit_model_audit_provider VARCHAR(255) NULL,
    ai_audit_model_rag VARCHAR(255) NULL,
    ai_audit_model_rag_provider VARCHAR(255) NULL,
    dify_calls INT NULL,
    last_error_code VARCHAR(64) NULL,
    last_error_message TEXT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    paths_truncated BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP NULL,
    updated_at TIMESTAMP NULL,
    UNIQUE KEY uk_vuln_audit_path_hash (vulnerability_id, path_key_hash),
    INDEX idx_vuln_audit_path_project (project_id),
    INDEX idx_vuln_audit_path_vulnerability (vulnerability_id),
    INDEX idx_vuln_audit_path_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='漏洞调用链路径级 AI 审计结果';

ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS
    proof_status VARCHAR(32) NULL COMMENT '统一判定：PROVEN/CANDIDATE/SANITIZED/NOT_REACHABLE/INCONCLUSIVE';

ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS
    confidence_score DOUBLE NULL COMMENT '统一证据置信度 0..1';

ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS
    finding_fingerprint VARCHAR(64) NULL COMMENT '跨行号和引擎稳定的语义路径指纹';

ALTER TABLE vulnerabilities MODIFY COLUMN slink TEXT NULL;

-- TT-21：AI 审计结果携带污点证据 JSON，TEXT(64KB) 反复触发 Data too long for column 'ai_audit_result'，
-- 升级为 MEDIUMTEXT（存量表由 MODIFY 生效；新库由 JPA columnDefinition 直接建列）
ALTER TABLE vulnerabilities MODIFY COLUMN ai_audit_result MEDIUMTEXT NULL;
ALTER TABLE component_vulnerabilities MODIFY COLUMN ai_audit_result MEDIUMTEXT NULL;
ALTER TABLE vulnerability_audit_paths MODIFY COLUMN ai_audit_result MEDIUMTEXT NULL;

-- 证据 envelope（finding 步骤 + callGraph 双份内容，制品检测链含 mapperCallerGraph）同样会超过
-- TEXT 64KB；与 TT-21 同因扩为 MEDIUMTEXT（存量库另由 FindingEvidenceJsonColumnMigration 兜底）
ALTER TABLE finding_evidence MODIFY COLUMN evidence_json MEDIUMTEXT NULL;

ALTER TABLE finding_evidence ADD COLUMN IF NOT EXISTS
    rule_code VARCHAR(128) NULL;

ALTER TABLE finding_evidence ADD COLUMN IF NOT EXISTS
    rule_version VARCHAR(128) NULL;

ALTER TABLE finding_evidence ADD COLUMN IF NOT EXISTS
    engine_version VARCHAR(128) NULL;

ALTER TABLE finding_evidence ADD COLUMN IF NOT EXISTS
    algorithm_version VARCHAR(128) NULL;

ALTER TABLE finding_evidence ADD COLUMN IF NOT EXISTS
    degradation_reason TEXT NULL;

-- 审计技能框架：项目级技能开关覆盖（阶段一，详见 docs/ai-skill-framework-design.md）
CREATE TABLE IF NOT EXISTS project_skill_config (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    project_id BIGINT NOT NULL COMMENT '项目 ID',
    skill_id VARCHAR(64) NOT NULL COMMENT '技能 ID（技能清单 manifest.id）',
    enabled BOOLEAN NOT NULL COMMENT '覆盖后的启用状态',
    params_json MEDIUMTEXT NULL COMMENT '技能参数化预留（JSON）',
    create_time TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    update_time TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_project_skill (project_id, skill_id),
    INDEX idx_psc_project (project_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='项目级审计技能配置';

-- 技能检测引擎配置（单例行）：skillMode 双模式（DIFY/SKILL）+ SKILL 直连 Provider 参数
CREATE TABLE IF NOT EXISTS skill_engine_config (
    id BIGINT PRIMARY KEY,
    skill_mode VARCHAR(16) NOT NULL DEFAULT 'DIFY' COMMENT '审计执行模式：DIFY=现状工作流 / SKILL=独立技能引擎直连 Provider',
    skill_protocol VARCHAR(32) NULL DEFAULT 'OPENAI_COMPATIBLE' COMMENT 'SKILL 直连协议：OPENAI_COMPATIBLE/DASHSCOPE/ANTHROPIC',
    skill_endpoint VARCHAR(512) NULL COMMENT 'Provider 端点（如 https://host/v1）',
    skill_api_key_encrypted VARCHAR(2048) NULL COMMENT 'Provider API Key（AES-GCM 密文）',
    skill_model VARCHAR(128) NULL COMMENT '模型名',
    skill_temperature DOUBLE NULL COMMENT '采样温度',
    skill_max_tokens INT NULL COMMENT 'max_tokens（0=按协议默认；Anthropic 必填）',
    skill_gray_project_ids_csv VARCHAR(1024) NULL COMMENT 'DIFY 全局模式下的 SKILL 灰度项目 ID（逗号分隔）',
    test_status VARCHAR(16) NULL COMMENT '最近测试：SUCCESS/FAILED',
    test_message VARCHAR(1024) NULL,
    test_at TIMESTAMP NULL,
    update_time TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='技能检测引擎配置（单例）';

ALTER TABLE skill_engine_config ADD COLUMN IF NOT EXISTS
    skill_model_source VARCHAR(16) NOT NULL DEFAULT 'SHARED'
    COMMENT 'SKILL 模式模型配置来源：SHARED=复用 AI 模型配置（默认）/ DEDICATED=本表独立直连参数';

-- SKILL 多轮上下文元数据（技能引擎模型配置复用方案 §5.5）
ALTER TABLE ai_chat_messages ADD COLUMN IF NOT EXISTS
    context_metadata_json MEDIUMTEXT NULL
    COMMENT 'SKILL 上下文元数据：mode/contextVersion/contextHash/methodIds/checkpoint';

-- Dify 远程同步状态机（§5.3：本地提交与远程同步解耦，可重试）
CREATE TABLE IF NOT EXISTS ai_model_config_sync_state (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    sync_target VARCHAR(64) NOT NULL COMMENT '同步目标（如 DIFY_PROVIDER）',
    config_version VARCHAR(64) NOT NULL COMMENT '本地配置版本（时间戳）',
    status VARCHAR(32) NOT NULL COMMENT 'DIFY_SYNC_PENDING/DIFY_SYNCED/DIFY_SYNC_FAILED',
    last_attempt_at TIMESTAMP NULL,
    last_success_at TIMESTAMP NULL,
    last_error VARCHAR(1024) NULL COMMENT '脱敏错误摘要',
    update_time TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_sync_target (sync_target)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='模型配置 Dify 远程同步状态';

CREATE TABLE IF NOT EXISTS source_file (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    project_id BIGINT NOT NULL,
    file_uuid VARCHAR(64) NOT NULL COMMENT '归档版本键(ProjectConfig.fileUuid)',
    path VARCHAR(1024) NOT NULL COMMENT '归档内相对路径(嵌套包为 outer.jar!inner 形态)',
    path_hash CHAR(64) NOT NULL COMMENT 'sha256(path)——突破 path(255) 前缀唯一碰撞',
    language VARCHAR(32) NOT NULL COMMENT 'java/go/php/javascript/other',
    sha256 CHAR(64) NOT NULL COMMENT '文件正文 sha256(幂等键)',
    content_key CHAR(64) NULL COMMENT 'blob 键(=正文 sha256);超单文件护栏未入库为 NULL→查询走归档兜底',
    content_bytes INT NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_src_proj_uuid_pathhash (project_id, file_uuid, path_hash),
    INDEX idx_src_sha (sha256),
    INDEX idx_src_path_prefix (project_id, file_uuid, path(191))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='补码内容库-文件级索引(正文在制品层,纯派生物)';

CREATE TABLE IF NOT EXISTS method_block (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    project_id BIGINT NOT NULL,
    file_uuid VARCHAR(64) NOT NULL COMMENT '冗余版本键,按版本过滤无需 join',
    file_id BIGINT NOT NULL,
    entry_path VARCHAR(1024) NOT NULL,
    language VARCHAR(32) NOT NULL,
    signature VARCHAR(1024) NOT NULL COMMENT 'Java=indexKeys 全键 / Go=go:pkg#Recv.M',
    signature_kind VARCHAR(16) NOT NULL COMMENT 'canonical/variant',
    signature_hash CHAR(64) NOT NULL COMMENT 'sha256(签名); 非唯一——跨文件同名合法歧义集',
    owner_name VARCHAR(512) NULL COMMENT '类FQN / Go 完整包路径',
    start_line INT NOT NULL,
    end_line INT NOT NULL,
    content_key CHAR(64) NOT NULL COMMENT 'blob 键(方法体正文 sha256);variant 行共享同键,不复制正文',
    content_bytes INT NOT NULL DEFAULT 0,
    related_hint VARCHAR(1024) NULL COMMENT 'G6 预留',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_blk_lookup (project_id, file_uuid, signature_hash),
    INDEX idx_blk_file (file_id),
    INDEX idx_blk_entry (project_id, file_uuid, entry_path(255)),
    INDEX idx_blk_owner (project_id, language, owner_name(191)),
    UNIQUE KEY uk_blk_file_kind_hash (file_id, signature_kind, signature_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='补码内容库-方法块索引(正文在制品层,纯派生物)';

CREATE TABLE IF NOT EXISTS code_store_import_state (
    project_id BIGINT PRIMARY KEY,
    file_uuid VARCHAR(64) NULL,
    artifact_sha256 CHAR(64) NULL,
    status VARCHAR(32) NOT NULL COMMENT 'RUNNING/READY/FAILED',
    blob_backend VARCHAR(16) NOT NULL COMMENT '导入所用后端 file/object',
    entry_count INT NOT NULL DEFAULT 0,
    block_count INT NOT NULL DEFAULT 0,
    bytes_total BIGINT NOT NULL DEFAULT 0 COMMENT 'blob 正文总字节(观测,不设配额)',
    error_message VARCHAR(2048) NULL,
    started_at TIMESTAMP NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='补码内容库导入状态(对齐 kb_md_ready 检查点模式)';
