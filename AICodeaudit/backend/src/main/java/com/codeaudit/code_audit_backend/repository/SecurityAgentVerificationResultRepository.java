package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.SecurityAgentVerificationResultRecord;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface SecurityAgentVerificationResultRepository extends JpaRepository<SecurityAgentVerificationResultRecord, Long> {
    List<SecurityAgentVerificationResultRecord> findByJobIdOrderByIdDesc(Long jobId);

    List<SecurityAgentVerificationResultRecord> findByRunIdOrderByIdAsc(Long runId);

    void deleteByProjectId(Long projectId);
}
