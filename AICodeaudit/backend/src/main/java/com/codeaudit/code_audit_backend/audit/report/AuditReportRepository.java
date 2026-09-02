package com.codeaudit.code_audit_backend.audit.report;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Repository
public interface AuditReportRepository extends JpaRepository<AuditReport, Long> {

    Optional<AuditReport> findTopByProjectIdOrderByCreatedAtDesc(Long projectId);

    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);
}
