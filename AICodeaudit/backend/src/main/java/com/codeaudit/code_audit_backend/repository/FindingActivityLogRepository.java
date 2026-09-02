package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.FindingActivityLog;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Repository
public interface FindingActivityLogRepository extends JpaRepository<FindingActivityLog, Long> {

    List<FindingActivityLog> findByFinding_IdOrderByCreatedAtDesc(Long findingId);

    List<FindingActivityLog> findByAuditTaskId(Long auditTaskId);

    @Query("SELECT COUNT(a) FROM FindingActivityLog a WHERE a.finding.project.id = :projectId "
            + "AND a.action = 'ai_suggest_accepted'")
    long countAcceptedSuggestionsByProjectId(@Param("projectId") Long projectId);

    @Modifying
    @Transactional
    @Query(value = "DELETE FROM finding_activity_log WHERE finding_id IN "
            + "(SELECT id FROM project_findings WHERE project_id = :projectId)",
            nativeQuery = true)
    void deleteByProjectId(@Param("projectId") Long projectId);
}
