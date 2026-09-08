package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Repository
public interface AiAuditBatchJobRepository extends JpaRepository<AiAuditBatchJob, Long> {

    List<AiAuditBatchJob> findByProjectIdOrderByCreatedAtDesc(Long projectId);

    Optional<AiAuditBatchJob> findTopByProjectIdAndStatusOrderByCreatedAtDesc(
            Long projectId, AiAuditBatchJob.JobStatus status);

    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);
}
