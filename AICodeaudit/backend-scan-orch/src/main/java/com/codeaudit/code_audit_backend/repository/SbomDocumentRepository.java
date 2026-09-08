package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.SbomDocument;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.List;

@Repository
public interface SbomDocumentRepository extends JpaRepository<SbomDocument, Long> {

    Optional<SbomDocument> findByAuditTaskId(Long auditTaskId);

    long countByCurrentSnapshotTrueAndStatus(String status);

    long countBySystemIdAndCurrentSnapshotTrueAndStatus(Long systemId, String status);

    @Query("SELECT DISTINCT d.systemId FROM SbomDocument d "
            + "WHERE d.currentSnapshot = true AND d.status = :status "
            + "AND (:systemId IS NULL OR d.systemId = :systemId)")
    List<Long> findCurrentReadySystemIds(
            @Param("status") String status,
            @Param("systemId") Long systemId);

    @Query("SELECT d FROM SbomDocument d "
            + "WHERE d.currentSnapshot = true AND d.status = :status "
            + "AND (:systemId IS NULL OR d.systemId = :systemId)")
    List<SbomDocument> findCurrentReadyDocuments(
            @Param("status") String status,
            @Param("systemId") Long systemId);

    @Modifying
    @Transactional
    @Query("UPDATE SbomDocument d SET d.currentSnapshot = false "
            + "WHERE d.projectId = :projectId AND d.currentSnapshot = true")
    int clearCurrentByProjectId(@Param("projectId") Long projectId);

    @Modifying
    @Transactional
    @Query("UPDATE SbomDocument d SET d.currentSnapshot = false "
            + "WHERE d.systemId = :systemId AND d.currentSnapshot = true")
    int clearCurrentBySystemId(@Param("systemId") Long systemId);

    @Transactional
    void deleteByProjectId(Long projectId);
}
