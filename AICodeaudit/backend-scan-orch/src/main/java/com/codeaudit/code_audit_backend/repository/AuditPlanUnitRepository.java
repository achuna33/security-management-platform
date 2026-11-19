package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import javax.persistence.LockModeType;
import org.springframework.data.jpa.repository.Lock;
import java.time.LocalDateTime;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Repository
public interface AuditPlanUnitRepository extends JpaRepository<AuditPlanUnitEntity, Long> {

    List<AuditPlanUnitEntity> findByPlanIdOrderByIdAsc(Long planId);

    org.springframework.data.domain.Page<AuditPlanUnitEntity> findByPlanIdOrderByIdAsc(
            Long planId, org.springframework.data.domain.Pageable pageable);

    Optional<AuditPlanUnitEntity> findByPlanIdAndUnitKey(Long planId, String unitKey);

    Optional<AuditPlanUnitEntity> findByPlanIdAndUnitKeyHash(Long planId, String unitKeyHash);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT u FROM AuditPlanUnitEntity u WHERE u.id = :unitId AND u.planId = :planId")
    Optional<AuditPlanUnitEntity> lockUnit(@Param("planId") Long planId, @Param("unitId") Long unitId);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE AuditPlanUnitEntity u SET u.v2ExecutionState = 'RUNNING', u.status = 'DISPATCHED', "
            + "u.semanticCoverage = 'OPEN', u.version = u.version + 1, "
            + "u.attemptNo = COALESCE(u.attemptNo, 0) + 1, "
            + "u.leaseEpoch = COALESCE(u.leaseEpoch, 0) + 1, u.leaseOwner = :owner, "
            + "u.leaseUntil = :until, u.attemptDeadline = :deadline "
            + "WHERE u.id = :unitId AND u.planId = :planId AND u.version = :version "
            + "AND COALESCE(u.attemptNo, 0) < :maxAttempts AND "
            + "(u.v2ExecutionState IN ('PENDING','FAILED','BLOCKED') "
            + "OR (u.v2ExecutionState = 'COMPLETED' AND u.semanticCoverage = 'OPEN') "
            + "OR (u.v2ExecutionState = 'RUNNING' AND u.leaseUntil <= :now))")
    int claimV2(@Param("planId") Long planId, @Param("unitId") Long unitId,
                @Param("version") Long version, @Param("owner") String owner,
                @Param("now") LocalDateTime now, @Param("until") LocalDateTime until,
                @Param("deadline") LocalDateTime deadline, @Param("maxAttempts") int maxAttempts);

    List<AuditPlanUnitEntity> findByPlanIdAndMandatoryTrue(Long planId);

    @Modifying
    @Transactional
    void deleteByPlanId(Long planId);
}
