package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.Project;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface ProjectRepository extends JpaRepository<Project, Long> {
    @org.springframework.data.jpa.repository.Lock(javax.persistence.LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT p FROM Project p WHERE p.id = :projectId")
    java.util.Optional<Project> lockForAuditPublication(@Param("projectId") Long projectId);
    List<Project> findBySystemId(Long systemId);

    List<Project> findBySystemIdIn(List<Long> systemIds);

    long countByStatus(Project.ProjectStatus status);

    Project findBySystemIdAndVersion(Long systemId, String version);

    @Query("SELECT p FROM Project p WHERE (:systemId IS NULL OR p.systemId = :systemId) "
            + "ORDER BY p.systemId ASC, p.createTime DESC, p.id DESC")
    List<Project> findByOptionalSystemIdOrderByLatest(@Param("systemId") Long systemId);
}
