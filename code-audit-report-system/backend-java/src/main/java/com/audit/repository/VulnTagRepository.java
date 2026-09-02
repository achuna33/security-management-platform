package com.audit.repository;

import com.audit.model.VulnTag;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public interface VulnTagRepository extends JpaRepository<VulnTag, Long> {
    Optional<VulnTag> findByName(String name);

    boolean existsByName(String name);

    List<VulnTag> findAllByOrderBySortOrderAscNameAsc();

    List<VulnTag> findByIdIn(Collection<Long> ids);

    @Query(value = "SELECT COUNT(*) FROM vulnerability_tags WHERE tag_id = :tagId", nativeQuery = true)
    long countUsages(@Param("tagId") Long tagId);
}
