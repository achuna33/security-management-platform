package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AnalysisRun;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface AnalysisRunRepository extends JpaRepository<AnalysisRun, Long> {

    Optional<AnalysisRun> findByAnalysisRunId(String analysisRunId);

    List<AnalysisRun> findByAuditTaskIdOrderByCreatedAtDesc(Long auditTaskId);

    List<AnalysisRun> findByProjectIdOrderByCreatedAtDesc(Long projectId);
}
