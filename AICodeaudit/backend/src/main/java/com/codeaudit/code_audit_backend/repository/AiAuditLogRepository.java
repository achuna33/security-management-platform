package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AiAuditLogEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

public interface AiAuditLogRepository extends JpaRepository<AiAuditLogEntity, Long>,
        JpaSpecificationExecutor<AiAuditLogEntity> {
}
