package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.ProjectComponent;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Repository
public interface ProjectComponentRepository extends JpaRepository<ProjectComponent, Long> {

    List<ProjectComponent> findByAuditTaskId(Long auditTaskId);

    List<ProjectComponent> findByProject_Id(Long projectId);

    long countByProject_Id(Long projectId);

    @Transactional
    void deleteByProject_Id(Long projectId);

    @Transactional
    void deleteByAuditTaskId(Long auditTaskId);
}
