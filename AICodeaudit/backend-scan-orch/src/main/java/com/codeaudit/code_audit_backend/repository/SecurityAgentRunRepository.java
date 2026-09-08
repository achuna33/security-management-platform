package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.SecurityAgentRun;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface SecurityAgentRunRepository extends JpaRepository<SecurityAgentRun, Long> {
    Optional<SecurityAgentRun> findTopByAuditTaskIdOrderByIdDesc(Long auditTaskId);

    List<SecurityAgentRun> findByProjectIdOrderByCreatedAtDesc(Long projectId);

    void deleteByProjectId(Long projectId);
}
