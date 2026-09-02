package com.audit.repository;

import com.audit.model.OperationAuditLog;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface OperationAuditLogRepository extends JpaRepository<OperationAuditLog, Long> {
}
