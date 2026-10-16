package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditTaskStageEvent;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

@Repository
public interface AuditTaskStageEventRepository extends JpaRepository<AuditTaskStageEvent, Long> {

    List<AuditTaskStageEvent> findByAuditTaskIdOrderByIdAsc(Long auditTaskId);

    Optional<AuditTaskStageEvent> findTopByAuditTaskIdOrderByIdDesc(Long auditTaskId);

    @Modifying
    @Transactional
    @Query("delete from AuditTaskStageEvent e where e.auditTaskId = :taskId")
    int deleteByAuditTaskId(@Param("taskId") Long taskId);

    /** T3/TODO-148：阶段耗时基线——窗口内全部阶段事件（含心跳明细，服务层聚合）。 */
    List<AuditTaskStageEvent> findByStartedAtAfterOrderByIdAsc(LocalDateTime since);
}
