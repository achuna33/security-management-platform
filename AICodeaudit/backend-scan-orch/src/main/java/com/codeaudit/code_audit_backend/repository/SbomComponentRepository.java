package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.SbomComponent;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Repository
public interface SbomComponentRepository extends JpaRepository<SbomComponent, Long> {

    @Query("SELECT c FROM SbomComponent c "
            + "WHERE c.sbomDocumentId IN ("
            + "SELECT d.id FROM SbomDocument d "
            + "WHERE d.currentSnapshot = true AND d.status = 'READY') "
            + "AND (:systemId IS NULL OR c.systemId = :systemId) "
            + "AND (:ecosystem IS NULL OR LOWER(c.ecosystem) = LOWER(:ecosystem)) "
            + "AND ((:packageNamesEmpty = false AND c.packageName IN :packageNames) "
            + "OR (:packageNamesEmpty = true AND (LOWER(c.normalizedName) LIKE LOWER(CONCAT('%', :keyword, '%')) "
            + "OR LOWER(c.packageName) LIKE LOWER(CONCAT('%', :keyword, '%')) "
            + "OR LOWER(c.groupName) LIKE LOWER(CONCAT('%', :keyword, '%')) "
            + "OR LOWER(c.artifactName) LIKE LOWER(CONCAT('%', :keyword, '%')) "
            + "OR LOWER(c.purl) LIKE LOWER(CONCAT('%', :keyword, '%')) "
            + "OR (:compactKeywordEmpty = false AND LOWER(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(c.packageName, ':', ''), '-', ''), '_', ''), '.', ''), '/', ''), ' ', '')) LIKE LOWER(CONCAT('%', :compactKeyword, '%'))) "
            + "OR (:compactKeywordEmpty = false AND LOWER(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(c.artifactName, ':', ''), '-', ''), '_', ''), '.', ''), '/', ''), ' ', '')) LIKE LOWER(CONCAT('%', :compactKeyword, '%')))))) "
            + "ORDER BY c.systemId ASC, c.projectVersion ASC, c.ecosystem ASC, c.packageName ASC, c.version ASC")
    List<SbomComponent> searchCurrentComponents(
            @Param("keyword") String keyword,
            @Param("compactKeyword") String compactKeyword,
            @Param("compactKeywordEmpty") boolean compactKeywordEmpty,
            @Param("packageNames") List<String> packageNames,
            @Param("packageNamesEmpty") boolean packageNamesEmpty,
            @Param("ecosystem") String ecosystem,
            @Param("systemId") Long systemId,
            Pageable pageable);

    List<SbomComponent> findBySbomDocumentId(Long sbomDocumentId);

    List<SbomComponent> findByProjectId(Long projectId);

    @Transactional
    void deleteBySbomDocumentId(Long sbomDocumentId);

    @Transactional
    void deleteByProjectId(Long projectId);
}
