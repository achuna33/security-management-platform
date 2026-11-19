package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditEvidenceSnapshot;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface AuditEvidenceSnapshotRepository extends JpaRepository<AuditEvidenceSnapshot, Long> {
    Optional<AuditEvidenceSnapshot> findByIdAndProjectIdAndState(Long id, Long projectId, String state);
    Optional<AuditEvidenceSnapshot> findByProjectIdAndSnapshotKeyAndState(Long projectId, String snapshotKey, String state);
    Optional<AuditEvidenceSnapshot> findFirstByProjectIdAndStateOrderByIdDesc(Long projectId, String state);
}
