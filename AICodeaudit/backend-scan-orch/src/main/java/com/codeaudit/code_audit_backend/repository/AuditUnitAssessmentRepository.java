package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditUnitAssessmentEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import java.util.Optional;

public interface AuditUnitAssessmentRepository extends JpaRepository<AuditUnitAssessmentEntity, Long> {
    @org.springframework.data.jpa.repository.Lock(javax.persistence.LockModeType.PESSIMISTIC_WRITE)
    @org.springframework.data.jpa.repository.Query("SELECT a FROM AuditUnitAssessmentEntity a WHERE a.id = :id AND a.projectId = :projectId")
    Optional<AuditUnitAssessmentEntity> lockForPublication(@org.springframework.data.repository.query.Param("id") Long id,
            @org.springframework.data.repository.query.Param("projectId") Long projectId);
    Optional<AuditUnitAssessmentEntity> findByPlanUnitIdAndAttemptNo(Long planUnitId, int attemptNo);
    Optional<AuditUnitAssessmentEntity> findByIdAndProjectId(Long id, Long projectId);
    Page<AuditUnitAssessmentEntity> findByProjectIdAndPlanIdOrderByIdAsc(Long projectId, Long planId, Pageable pageable);
}
