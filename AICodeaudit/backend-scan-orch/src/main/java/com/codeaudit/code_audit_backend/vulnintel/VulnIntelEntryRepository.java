package com.codeaudit.code_audit_backend.vulnintel;

import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;

public interface VulnIntelEntryRepository extends JpaRepository<VulnIntelEntry, Long> {

    @Modifying
    @Transactional
    void deleteByEcosystem(String ecosystem);

    @Modifying
    @Transactional
    @Query("DELETE FROM VulnIntelEntry e WHERE e.ecosystem = :ecosystem AND e.syncedAt < :before")
    int deleteByEcosystemAndSyncedAtBefore(
            @Param("ecosystem") String ecosystem,
            @Param("before") LocalDateTime before);

    long countByEcosystem(String ecosystem);

    @Query(value = "SELECT 1 FROM vuln_intel_entries LIMIT 1", nativeQuery = true)
    Integer peekAny();

    @Query(value = "SELECT 1 FROM INFORMATION_SCHEMA.STATISTICS "
            + "WHERE TABLE_SCHEMA = DATABASE() "
            + "AND TABLE_NAME = 'vuln_intel_entries' "
            + "AND INDEX_NAME = 'ft_vuln_intel_package_name' "
            + "LIMIT 1", nativeQuery = true)
    Integer peekPackageNameFullTextIndex();

    default boolean hasAnyEntry() {
        Integer row = peekAny();
        return row != null;
    }

    default boolean hasPackageNameFullTextIndex() {
        Integer row = peekPackageNameFullTextIndex();
        return row != null;
    }

    /**
     * 优先使用前缀 / 精确 / Maven 坐标匹配（可走 eco+pkg 索引）。
     */
    @Query(value = "SELECT DISTINCT ecosystem, package_name FROM vuln_intel_entries "
            + "WHERE (:ecosystem = 'all' OR ecosystem = :ecosystem) AND ("
            + "LOWER(package_name) = LOWER(:keyword) "
            + "OR LOWER(package_name) LIKE LOWER(CONCAT(:keyword, '%')) "
            + "OR LOWER(package_name) LIKE LOWER(CONCAT('%:', :keyword, '%')) "
            + "OR LOWER(package_name) LIKE LOWER(CONCAT('%.', :keyword, '%'))) "
            + "LIMIT :limit", nativeQuery = true)
    List<Object[]> findDistinctPackagesByPrefix(
            @Param("ecosystem") String ecosystem,
            @Param("keyword") String keyword,
            @Param("limit") int limit);

    /**
     * FULLTEXT 模糊匹配（需 ft_vuln_intel_package_name 索引）。
     */
    @Query(value = "SELECT DISTINCT ecosystem, package_name FROM vuln_intel_entries "
            + "WHERE (:ecosystem = 'all' OR ecosystem = :ecosystem) "
            + "AND MATCH(package_name) AGAINST(:keyword IN BOOLEAN MODE) "
            + "LIMIT :limit", nativeQuery = true)
    List<Object[]> findDistinctPackagesByFullText(
            @Param("ecosystem") String ecosystem,
            @Param("keyword") String keyword,
            @Param("limit") int limit);

    /**
     * 兜底：子串匹配，仅在前几种策略命中不足时使用。
     */
    @Query(value = "SELECT DISTINCT ecosystem, package_name FROM vuln_intel_entries "
            + "WHERE (:ecosystem = 'all' OR ecosystem = :ecosystem) "
            + "AND LOWER(package_name) LIKE LOWER(CONCAT('%', :keyword, '%')) "
            + "LIMIT :limit", nativeQuery = true)
    List<Object[]> findDistinctPackagesByContains(
            @Param("ecosystem") String ecosystem,
            @Param("keyword") String keyword,
            @Param("limit") int limit);

    @Query("SELECT e FROM VulnIntelEntry e WHERE e.ecosystem = :ecosystem "
            + "AND e.packageName IN :packageNames ORDER BY e.published DESC")
    List<VulnIntelEntry> findByEcosystemAndPackageNameInOrderByPublishedDesc(
            @Param("ecosystem") String ecosystem,
            @Param("packageNames") List<String> packageNames,
            Pageable pageable);

    @Query("SELECT e FROM VulnIntelEntry e WHERE e.ecosystem = :ecosystem "
            + "AND LOWER(e.packageName) LIKE LOWER(CONCAT('%', :keyword, '%'))")
    List<VulnIntelEntry> searchByEcosystemAndKeyword(
            @Param("ecosystem") String ecosystem,
            @Param("keyword") String keyword,
            Pageable pageable);

    @Query("SELECT e FROM VulnIntelEntry e WHERE LOWER(e.packageName) LIKE LOWER(CONCAT('%', :keyword, '%'))")
    List<VulnIntelEntry> searchAllEcosystemsByKeyword(
            @Param("keyword") String keyword,
            Pageable pageable);

    List<VulnIntelEntry> findByPrimaryCve(String primaryCve);

    List<VulnIntelEntry> findByOsvIdIgnoreCase(String osvId);

    @Query("SELECT e FROM VulnIntelEntry e WHERE CONCAT(',', e.cveIds, ',') LIKE CONCAT('%,', :cveId, ',%')")
    List<VulnIntelEntry> findByCveIdMatch(@Param("cveId") String cveId);

    List<VulnIntelEntry> findByCveIdsIsNotNull();

    /** NVD 补强候选收集：仅取 cveIds 列，避免整表实体加载进持久化上下文。 */
    @Query("SELECT e.cveIds FROM VulnIntelEntry e WHERE e.cveIds IS NOT NULL")
    List<String> findCveIdsColumn();
}
