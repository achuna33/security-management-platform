package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.FindingActivityLog;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface FindingActivityLogRepository extends JpaRepository<FindingActivityLog, Long> {

    List<FindingActivityLog> findByFinding_IdOrderByCreatedAtDesc(Long findingId);

    @Query("SELECT COUNT(a) FROM FindingActivityLog a WHERE a.finding.project.id = :projectId "
            + "AND a.action = 'ai_suggest_accepted'")
    long countAcceptedSuggestionsByProjectId(@Param("projectId") Long projectId);
}
