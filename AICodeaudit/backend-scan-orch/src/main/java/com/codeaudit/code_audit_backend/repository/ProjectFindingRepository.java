package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.ProjectFinding;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Repository
public interface ProjectFindingRepository extends JpaRepository<ProjectFinding, Long> {

    @Query("SELECT pf FROM ProjectFinding pf WHERE pf.vulnOpsSyncStatus IN :statuses "
            + "AND (pf.vulnOpsLastSyncAt IS NULL OR pf.vulnOpsLastSyncAt < :before) "
            + "ORDER BY pf.vulnOpsLastSyncAt ASC")
    List<ProjectFinding> findVulnOpsSyncRetryCandidates(
            @Param("statuses") List<String> statuses,
            @Param("before") java.time.LocalDateTime before,
            org.springframework.data.domain.Pageable pageable);

    Optional<ProjectFinding> findByProject_IdAndFingerprint(Long projectId, String fingerprint);

    Optional<ProjectFinding> findByVulnNo(String vulnNo);

    List<ProjectFinding> findByVulnNoIsNull();

    List<ProjectFinding> findByProject_Id(Long projectId);

    List<ProjectFinding> findByProject_IdIn(List<Long> projectIds);

    List<ProjectFinding> findByProject_IdAndKind(Long projectId, String kind);

    List<ProjectFinding> findByProject_IdAndStatus(Long projectId, String status);

    List<ProjectFinding> findByProject_IdAndKindAndStatus(Long projectId, String kind, String status);

    @Query("SELECT pf FROM ProjectFinding pf WHERE pf.project.id = :projectId "
            + "AND (:kind IS NULL OR pf.kind = :kind) "
            + "AND (:status IS NULL OR pf.status = :status) "
            + "AND (:severity IS NULL OR pf.severity = :severity)")
    org.springframework.data.domain.Page<ProjectFinding> findByProjectFilters(
            @Param("projectId") Long projectId,
            @Param("kind") String kind,
            @Param("status") String status,
            @Param("severity") String severity,
            org.springframework.data.domain.Pageable pageable);

    @Query("SELECT pf FROM ProjectFinding pf WHERE pf.dueDate IS NOT NULL "
            + "AND pf.dueDate < CURRENT_DATE "
            + "AND pf.status IN :statuses")
    List<ProjectFinding> findOverdue(@Param("statuses") List<String> statuses);

    @Query("SELECT pf FROM ProjectFinding pf WHERE pf.project.id = :projectId "
            + "AND pf.dueDate IS NOT NULL AND pf.dueDate < CURRENT_DATE "
            + "AND pf.status IN :statuses")
    List<ProjectFinding> findOverdueByProject(@Param("projectId") Long projectId,
                                              @Param("statuses") List<String> statuses);

    @Query("SELECT COUNT(pf) FROM ProjectFinding pf WHERE pf.project.id = :projectId "
            + "AND pf.dueDate IS NOT NULL AND pf.dueDate >= CURRENT_DATE "
            + "AND pf.dueDate <= :until AND pf.status IN :statuses")
    long countDueWithinByProject(@Param("projectId") Long projectId,
                                 @Param("until") java.time.LocalDate until,
                                 @Param("statuses") List<String> statuses);

    @Query("SELECT COUNT(pf) FROM ProjectFinding pf WHERE pf.project.id = :projectId "
            + "AND pf.aiSuggestedStatus IS NOT NULL AND pf.aiSuggestedStatus <> '' "
            + "AND pf.status <> pf.aiSuggestedStatus")
    long countSuggestionPendingByProjectId(@Param("projectId") Long projectId);

    long countByProject_Id(Long projectId);

    long countByProject_IdAndStatus(Long projectId, String status);

    @Query("SELECT DISTINCT pf.project.id FROM ProjectFinding pf "
            + "WHERE pf.project.id IN :projectIds AND pf.status IN :statuses")
    List<Long> findProjectIdsWithStatuses(@Param("projectIds") List<Long> projectIds,
                                          @Param("statuses") List<String> statuses);

    long countByProject_IdAndKind(Long projectId, String kind);

    @Query("SELECT COUNT(pf) FROM ProjectFinding pf WHERE pf.project.id = :projectId "
            + "AND pf.aiAuditResult IS NOT NULL AND pf.aiAuditResult <> ''")
    long countAuditedByProjectId(@Param("projectId") Long projectId);

    @Modifying
    @Transactional
    @Query("UPDATE ProjectFinding pf SET pf.aiAuditResult = :aiAuditResult, "
            + "pf.aiAuditConclusion = :aiAuditConclusion, "
            + "pf.aiSuggestedStatus = :aiSuggestedStatus, "
            + "pf.reviewReasonCode = :reviewReasonCode, "
            + "pf.updatedAt = :updatedAt WHERE pf.id = :id")
    int updateAiAuditById(@Param("id") Long id,
                          @Param("aiAuditResult") String aiAuditResult,
                          @Param("aiAuditConclusion") String aiAuditConclusion,
                          @Param("aiSuggestedStatus") String aiSuggestedStatus,
                          @Param("reviewReasonCode") String reviewReasonCode,
                          @Param("updatedAt") java.time.LocalDateTime updatedAt);

    @Query("SELECT COUNT(pf) FROM ProjectFinding pf WHERE pf.project.id = :projectId "
            + "AND pf.aiSuggestedStatus IS NOT NULL AND pf.aiSuggestedStatus <> ''")
    long countWithAiSuggestionByProjectId(@Param("projectId") Long projectId);

    List<ProjectFinding> findByProject_IdAndResolutionType(Long projectId, String resolutionType);

    long countByProject_IdAndResolutionType(Long projectId, String resolutionType);

    @Modifying
    @Transactional
    @Query("DELETE FROM ProjectFinding pf WHERE pf.project.id = :projectId")
    void deleteByProjectId(@Param("projectId") Long projectId);
}
