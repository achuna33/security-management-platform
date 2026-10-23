-- PR-6 观测面测试建表：与生产 MySQL 同列名（链证据统计 SQL 只依赖这些列；
-- LIKE / COUNT / CHAR_LENGTH / NOT EXISTS 在 MySQL 与 H2 双兼容）。H2 专用脚本。
CREATE TABLE vulnerabilities (
  id BIGINT PRIMARY KEY,
  project_id BIGINT,
  call_graph CLOB
);

CREATE TABLE audit_chain (
  id BIGINT PRIMARY KEY,
  project_id BIGINT,
  chain_id VARCHAR(128),
  entry_type VARCHAR(32),
  coverage_json CLOB
);

CREATE TABLE audit_chain_edge (
  id BIGINT PRIMARY KEY,
  chain_entity_id BIGINT
);
