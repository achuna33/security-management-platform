package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditPlanEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.data.jpa.repository.Lock;
import javax.persistence.LockModeType;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface AuditPlanRepository extends JpaRepository<AuditPlanEntity, Long> {

    @Query("SELECT p FROM AuditPlanEntity p WHERE p.projectId = :projectId AND p.scene = :scene "
            + "AND p.status = :status AND (p.contractVersion IS NULL OR p.contractVersion = 1) "
            + "AND p.id = (SELECT MAX(p2.id) FROM AuditPlanEntity p2 WHERE p2.projectId = :projectId "
            + "AND p2.scene = :scene AND p2.status = :status "
            + "AND (p2.contractVersion IS NULL OR p2.contractVersion = 1))")
    Optional<AuditPlanEntity> findFirstByProjectIdAndSceneAndStatusOrderByIdDesc(
            @Param("projectId") Long projectId, @Param("scene") String scene, @Param("status") String status);

    Optional<AuditPlanEntity> findByProjectIdAndOwnerKindAndOwnerIdAndContractVersion(
            Long projectId, String ownerKind, Long ownerId, Integer contractVersion);

    @Lock(LockModeType.PESSIMISTIC_READ)
    @Query("SELECT p FROM AuditPlanEntity p WHERE p.id = :id")
    Optional<AuditPlanEntity> lockById(@Param("id") Long id);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT p FROM AuditPlanEntity p WHERE p.id = :id")
    Optional<AuditPlanEntity> lockForCancellation(@Param("id") Long id);

    List<AuditPlanEntity> findByProjectIdOrderByIdDesc(Long projectId);
}
