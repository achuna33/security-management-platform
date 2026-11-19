CREATE TABLE IF NOT EXISTS audit_evidence_snapshot (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  scan_task_id BIGINT NULL,
  contract_version INT NOT NULL DEFAULT 2,
  state VARCHAR(24) NOT NULL,
  artifact_ref VARCHAR(2048) NOT NULL,
  artifact_sha256 VARCHAR(64) NOT NULL,
  snapshot_key VARCHAR(64) NOT NULL,
  facts_digest VARCHAR(64) NOT NULL,
  inventory_version VARCHAR(128) NOT NULL,
  extractor_version VARCHAR(128) NOT NULL,
  inventory_completeness VARCHAR(24) NOT NULL,
  manifest_json LONGTEXT NOT NULL,
  entries_json LONGTEXT NOT NULL,
  facts_json LONGTEXT NOT NULL,
  debts_json LONGTEXT NOT NULL,
  created_at DATETIME NOT NULL,
  UNIQUE KEY uk_audit_snapshot_key (project_id, snapshot_key),
  KEY idx_audit_snapshot_project_task (project_id, scan_task_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS audit_unit_assessment (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  plan_id BIGINT NOT NULL,
  plan_unit_id BIGINT NOT NULL,
  attempt_no INT NOT NULL,
  contract_version INT NOT NULL DEFAULT 2,
  run_fingerprint VARCHAR(64) NOT NULL,
  assessment_key VARCHAR(64) NOT NULL,
  assessment_json LONGTEXT NOT NULL,
  publication_json LONGTEXT NOT NULL,
  version BIGINT DEFAULT 0,
  created_at DATETIME NOT NULL,
  UNIQUE KEY uk_assessment_attempt (plan_unit_id, attempt_no),
  UNIQUE KEY uk_assessment_key (assessment_key),
  KEY idx_assessment_project_plan (project_id, plan_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS audit_plan (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  scene VARCHAR(64),
  mode VARCHAR(32),
  status VARCHAR(32),
  total_before_cap INT,
  truncated BIT,
  mandatory_count INT,
  created_at DATETIME NOT NULL,
  updated_at DATETIME,
  KEY idx_audit_plan_project (project_id, scene)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS audit_plan_unit (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  plan_id BIGINT NOT NULL,
  unit_key VARCHAR(512) NOT NULL,
  origins VARCHAR(256),
  mandatory BIT NOT NULL,
  priority DOUBLE,
  depth VARCHAR(16),
  status VARCHAR(16),
  evidence_json TEXT,
  created_at DATETIME NOT NULL,
  KEY idx_audit_plan_unit_plan (plan_id),
  KEY idx_audit_plan_unit_mandatory (plan_id, mandatory)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan' AND column_name = 'contract_version'), 'SELECT 1', 'ALTER TABLE audit_plan ADD COLUMN contract_version INT NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan' AND column_name = 'snapshot_id'), 'SELECT 1', 'ALTER TABLE audit_plan ADD COLUMN snapshot_id BIGINT NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan' AND column_name = 'owner_kind'), 'SELECT 1', 'ALTER TABLE audit_plan ADD COLUMN owner_kind VARCHAR(64) NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan' AND column_name = 'owner_id'), 'SELECT 1', 'ALTER TABLE audit_plan ADD COLUMN owner_id BIGINT NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan' AND column_name = 'run_fingerprint'), 'SELECT 1', 'ALTER TABLE audit_plan ADD COLUMN run_fingerprint VARCHAR(64) NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan' AND column_name = 'manifest_json'), 'SELECT 1', 'ALTER TABLE audit_plan ADD COLUMN manifest_json LONGTEXT NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan' AND column_name = 'budget_json'), 'SELECT 1', 'ALTER TABLE audit_plan ADD COLUMN budget_json LONGTEXT NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan_unit' AND column_name = 'unit_key_hash'), 'SELECT 1', 'ALTER TABLE audit_plan_unit ADD COLUMN unit_key_hash VARCHAR(64) NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan_unit' AND column_name = 'scope_json'), 'SELECT 1', 'ALTER TABLE audit_plan_unit ADD COLUMN scope_json LONGTEXT NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan_unit' AND column_name = 'v2_execution_state'), 'SELECT 1', 'ALTER TABLE audit_plan_unit ADD COLUMN v2_execution_state VARCHAR(24) NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan_unit' AND column_name = 'semantic_coverage'), 'SELECT 1', 'ALTER TABLE audit_plan_unit ADD COLUMN semantic_coverage VARCHAR(24) NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan_unit' AND column_name = 'attempt_no'), 'SELECT 1', 'ALTER TABLE audit_plan_unit ADD COLUMN attempt_no INT NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan_unit' AND column_name = 'version'), 'SELECT 1', 'ALTER TABLE audit_plan_unit ADD COLUMN version BIGINT DEFAULT 0');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan_unit' AND column_name = 'lease_owner'), 'SELECT 1', 'ALTER TABLE audit_plan_unit ADD COLUMN lease_owner VARCHAR(128) NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan_unit' AND column_name = 'lease_until'), 'SELECT 1', 'ALTER TABLE audit_plan_unit ADD COLUMN lease_until DATETIME NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan_unit' AND column_name = 'lease_epoch'), 'SELECT 1', 'ALTER TABLE audit_plan_unit ADD COLUMN lease_epoch BIGINT NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan_unit' AND column_name = 'attempt_deadline'), 'SELECT 1', 'ALTER TABLE audit_plan_unit ADD COLUMN attempt_deadline DATETIME NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'audit_plan_unit' AND column_name = 'current_assessment_id'), 'SELECT 1', 'ALTER TABLE audit_plan_unit ADD COLUMN current_assessment_id BIGINT NULL');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

UPDATE audit_plan_unit SET version = 0 WHERE version IS NULL;

SET @authz_v2_ddl = IF(NOT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'project_configs') OR EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'project_configs' AND column_name = 'ai_audit_contract_mode'), 'SELECT 1', 'ALTER TABLE project_configs ADD COLUMN ai_audit_contract_mode VARCHAR(24) NULL DEFAULT ''LEGACY''');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(NOT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'project_configs') OR EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'project_configs' AND column_name = 'ai_audit_shadow_token_budget'), 'SELECT 1', 'ALTER TABLE project_configs ADD COLUMN ai_audit_shadow_token_budget BIGINT NULL DEFAULT 0');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'audit_plan' AND index_name = 'uk_audit_plan_owner_v2'), 'SELECT 1', 'ALTER TABLE audit_plan ADD UNIQUE KEY uk_audit_plan_owner_v2 (project_id, owner_kind, owner_id, contract_version)');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;

SET @authz_v2_ddl = IF(EXISTS(SELECT 1 FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'audit_plan_unit' AND index_name = 'uk_audit_plan_unit_hash'), 'SELECT 1', 'ALTER TABLE audit_plan_unit ADD UNIQUE KEY uk_audit_plan_unit_hash (plan_id, unit_key_hash)');
PREPARE authz_v2_stmt FROM @authz_v2_ddl;
EXECUTE authz_v2_stmt;
DEALLOCATE PREPARE authz_v2_stmt;
