package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.Project;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface ProjectRepository extends JpaRepository<Project, Long> {
    List<Project> findBySystemId(Long systemId);

    Project findBySystemIdAndVersion(Long systemId, String version);
}
