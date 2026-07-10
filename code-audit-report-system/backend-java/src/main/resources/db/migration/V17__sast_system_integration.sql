-- SAST (AICodeaudit) system integration: link vuln-ops systems to SAST system IDs
ALTER TABLE systems
    ADD COLUMN sast_system_id BIGINT NULL COMMENT 'AICodeaudit SAST 系统 ID';

CREATE UNIQUE INDEX uk_systems_sast_system_id ON systems (sast_system_id);
