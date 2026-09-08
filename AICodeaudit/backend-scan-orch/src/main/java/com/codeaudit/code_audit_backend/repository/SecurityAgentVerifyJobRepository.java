package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.SecurityAgentVerifyJobRecord;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface SecurityAgentVerifyJobRepository extends JpaRepository<SecurityAgentVerifyJobRecord, Long> {
    List<SecurityAgentVerifyJobRecord> findByRunIdOrderByIdAsc(Long runId);

    List<SecurityAgentVerifyJobRecord> findByProjectIdAndRunIdOrderByIdAsc(Long projectId, Long runId);

    List<SecurityAgentVerifyJobRecord> findByProjectIdAndFingerprintOrderByCreatedAtDesc(
            Long projectId, String fingerprint);

    void deleteByProjectId(Long projectId);
}
