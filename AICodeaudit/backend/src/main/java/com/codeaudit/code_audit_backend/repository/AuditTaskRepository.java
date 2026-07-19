package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditTask;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Repository
public interface AuditTaskRepository extends JpaRepository<AuditTask, Long> {
    List<AuditTask> findByProjectId(Long projectId);

    @Modifying
    @Transactional
    @Query(value = "DELETE FROM audit_tasks WHERE project_id = :projectId", nativeQuery = true)
    void deleteByProjectId(@Param("projectId") Long projectId);

    Optional<AuditTask> findTopByIdempotencyKeyOrderByIdDesc(String idempotencyKey);

    boolean existsByProjectIdAndRevisionAndEngineAndStatusIn(
            Long projectId,
            String revision,
            String engine,
            List<AuditTask.TaskStatus> statuses
    );

    Optional<AuditTask> findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(Long projectId, AuditTask.TaskStatus status);

    long countByStatus(AuditTask.TaskStatus status);

    boolean existsByProjectIdAndStatusIn(Long projectId, List<AuditTask.TaskStatus> statuses);

    boolean existsByProjectIdAndStatus(Long projectId, AuditTask.TaskStatus status);

    Optional<AuditTask> findTopByProjectIdAndStatusInOrderByIdDesc(
            Long projectId,
            List<AuditTask.TaskStatus> statuses
    );

    List<AuditTask> findByStatusIn(List<AuditTask.TaskStatus> statuses);

    List<AuditTask> findByProjectIdAndRevisionOrderByIdDesc(Long projectId, String revision);

    @Query("select t.cancelRequested from AuditTask t where t.id = :id")
    Boolean findCancelRequestedById(@Param("id") Long id);

    @Modifying
    @Transactional
    @Query("update AuditTask t set t.progressPercent = :progressPercent, t.progressStage = :stage where t.id = :id")
    int updateProgressById(@Param("id") Long id,
                           @Param("progressPercent") int progressPercent,
                           @Param("stage") String stage);

    java.util.Optional<AuditTask> findTopByProjectIdAndRevisionAndStatusOrderByIdDesc(
            Long projectId,
            String revision,
            AuditTask.TaskStatus status
    );

    @Query(value = "SELECT * FROM audit_tasks FORCE INDEX (idx_audit_tasks_project_status_id) "
            + "WHERE project_id = :projectId "
            + "AND status = :#{#status.name()} "
            + "AND id < :id "
            + "ORDER BY id DESC "
            + "LIMIT 1",
            nativeQuery = true)
    java.util.Optional<AuditTask> findTopByProjectIdAndStatusAndIdLessThanOrderByIdDesc(
            @Param("projectId") Long projectId,
            @Param("status") AuditTask.TaskStatus status,
            @Param("id") Long id
    );
}
