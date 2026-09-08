package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.ProjectConfig;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface ProjectConfigRepository extends JpaRepository<ProjectConfig, Long> {
    ProjectConfig findByProjectId(Long projectId);
    ProjectConfig findByFileUuid(String fileUuid);
}