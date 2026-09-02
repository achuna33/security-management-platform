package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.AuditTask;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Repository
public interface ProjectComponentRepository extends JpaRepository<ProjectComponent, Long> {

    List<ProjectComponent> findByAuditTaskId(Long auditTaskId);

    List<ProjectComponent> findByProject_Id(Long projectId);

    @Query("SELECT pc FROM ProjectComponent pc "
            + "JOIN FETCH pc.project p "
            + "JOIN FETCH pc.auditTask t "
            + "WHERE t.status = :status "
            + "AND t.id = (SELECT MAX(pc2.auditTask.id) FROM ProjectComponent pc2 "
            + "WHERE pc2.project.id = p.id AND pc2.auditTask.status = :status) "
            + "AND (:systemId IS NULL OR p.systemId = :systemId) "
            + "AND (:ecosystem IS NULL OR LOWER(pc.ecosystem) = LOWER(:ecosystem)) "
            + "AND ( "
            + "  (:packageNamesEmpty = false AND pc.packageName IN :packageNames) "
            + "  OR ( "
            + "    :packageNamesEmpty = true "
            + "    AND ( "
            + "      LOWER(pc.packageName) LIKE LOWER(CONCAT('%', :keyword, '%')) "
            + "      OR ( "
            + "        :compactKeywordEmpty = false "
            + "        AND LOWER(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE("
            + "          pc.packageName, ':', ''), '-', ''), '_', ''), '.', ''), '/', ''), ' ', '')) "
            + "          LIKE LOWER(CONCAT('%', :compactKeyword, '%')) "
            + "      ) "
            + "    ) "
            + "  ) "
            + ") "
            + "ORDER BY p.systemId ASC, p.version ASC, pc.ecosystem ASC, pc.packageName ASC, pc.version ASC")
    List<ProjectComponent> findLatestSuccessComponentsByPackageKeyword(
            @Param("keyword") String keyword,
            @Param("compactKeyword") String compactKeyword,
            @Param("compactKeywordEmpty") boolean compactKeywordEmpty,
            @Param("packageNames") List<String> packageNames,
            @Param("packageNamesEmpty") boolean packageNamesEmpty,
            @Param("ecosystem") String ecosystem,
            @Param("systemId") Long systemId,
            @Param("status") AuditTask.TaskStatus status,
            Pageable pageable);

    @Query("SELECT MAX(pc.auditTask.id) FROM ProjectComponent pc "
            + "WHERE pc.auditTask.status = :status GROUP BY pc.project.id")
    List<Long> findLatestSuccessfulComponentTaskIds(@Param("status") AuditTask.TaskStatus status);

    @Query("SELECT MAX(pc.auditTask.id) FROM ProjectComponent pc "
            + "WHERE pc.auditTask.status = :status "
            + "AND pc.project.id IN ("
            + "SELECT MAX(pc2.project.id) FROM ProjectComponent pc2 "
            + "WHERE pc2.auditTask.status = :status GROUP BY pc2.project.systemId) "
            + "GROUP BY pc.project.systemId")
    List<Long> findLatestVersionSuccessfulComponentTaskIdsBySystem(
            @Param("status") AuditTask.TaskStatus status);

    @Query("SELECT MAX(pc.auditTask.id) FROM ProjectComponent pc "
            + "WHERE pc.auditTask.status = :status "
            + "AND pc.project.systemId = :systemId "
            + "AND pc.project.id = (SELECT MAX(pc2.project.id) FROM ProjectComponent pc2 "
            + "WHERE pc2.auditTask.status = :status AND pc2.project.systemId = :systemId)")
    Long findLatestVersionSuccessfulComponentTaskIdBySystemId(
            @Param("status") AuditTask.TaskStatus status,
            @Param("systemId") Long systemId);

    @Query("SELECT MAX(pc.auditTask.id) FROM ProjectComponent pc "
            + "WHERE pc.auditTask.status = :status "
            + "AND pc.project.systemId = :systemId "
            + "GROUP BY pc.project.id")
    List<Long> findLatestSuccessfulComponentTaskIdsBySystemId(
            @Param("status") AuditTask.TaskStatus status,
            @Param("systemId") Long systemId);

    long countByAuditTaskId(Long auditTaskId);

    long countByProject_Id(Long projectId);

    @Query("SELECT COUNT(pc) FROM ProjectComponent pc "
            + "WHERE pc.auditTask.id = :taskId "
            + "AND (LOWER(pc.packageName) LIKE LOWER(CONCAT('%', :keyword, '%')) "
            + "OR LOWER(COALESCE(pc.sourcePath, '')) LIKE LOWER(CONCAT('%', :keyword, '%')))")
    long countMatchingKeywordByAuditTaskId(
            @Param("taskId") Long taskId,
            @Param("keyword") String keyword);

    @Transactional
    void deleteByProject_Id(Long projectId);

    @Transactional
    void deleteByAuditTaskId(Long auditTaskId);
}
