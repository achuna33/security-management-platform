package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.SecurityAgentFinding;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface SecurityAgentFindingRepository extends JpaRepository<SecurityAgentFinding, Long> {
    List<SecurityAgentFinding> findByRunIdOrderByIdAsc(Long runId);

    List<SecurityAgentFinding> findByAuditTaskIdOrderByIdAsc(Long auditTaskId);

    List<SecurityAgentFinding> findByFindingIdOrderByCreatedAtDesc(Long findingId);

    List<SecurityAgentFinding> findByProjectIdAndFindingIdOrderByCreatedAtDesc(
            Long projectId, Long findingId);

    Optional<SecurityAgentFinding> findFirstByFindingIdAndAuditTaskIdOrderByIdDesc(
            Long findingId, Long auditTaskId);

    Optional<SecurityAgentFinding> findFirstByRunIdAndFingerprintOrderByIdDesc(
            Long runId, String fingerprint);

    void deleteByProjectId(Long projectId);
}
