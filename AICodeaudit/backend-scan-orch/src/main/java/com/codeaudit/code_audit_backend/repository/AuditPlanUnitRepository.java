package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Repository
public interface AuditPlanUnitRepository extends JpaRepository<AuditPlanUnitEntity, Long> {

    List<AuditPlanUnitEntity> findByPlanIdOrderByIdAsc(Long planId);

    Optional<AuditPlanUnitEntity> findByPlanIdAndUnitKey(Long planId, String unitKey);

    List<AuditPlanUnitEntity> findByPlanIdAndMandatoryTrue(Long planId);

    @Modifying
    @Transactional
    void deleteByPlanId(Long planId);
}
