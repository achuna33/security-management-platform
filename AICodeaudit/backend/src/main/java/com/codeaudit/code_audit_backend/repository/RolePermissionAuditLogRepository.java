package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.RolePermissionAuditLogEntity;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RolePermissionAuditLogRepository extends JpaRepository<RolePermissionAuditLogEntity, Long> {
}
