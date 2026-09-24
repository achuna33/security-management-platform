package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditPlanEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface AuditPlanRepository extends JpaRepository<AuditPlanEntity, Long> {

    Optional<AuditPlanEntity> findFirstByProjectIdAndSceneAndStatusOrderByIdDesc(
            Long projectId, String scene, String status);

    List<AuditPlanEntity> findByProjectIdOrderByIdDesc(Long projectId);
}
