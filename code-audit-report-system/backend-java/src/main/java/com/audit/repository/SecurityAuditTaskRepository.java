package com.audit.repository;

import com.audit.model.SecurityAuditTask;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface SecurityAuditTaskRepository extends JpaRepository<SecurityAuditTask, Long> {
    Optional<SecurityAuditTask> findByRequirementId(Long requirementId);

    boolean existsByRequirementId(Long requirementId);

    List<SecurityAuditTask> findByStatusOrderByCreatedAtDesc(String status);

    List<SecurityAuditTask> findByAssigneeIdOrderByCreatedAtDesc(Long assigneeId);

    List<SecurityAuditTask> findAllByOrderByCreatedAtDesc();
}
