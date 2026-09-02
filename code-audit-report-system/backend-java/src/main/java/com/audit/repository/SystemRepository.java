package com.audit.repository;

import com.audit.model.System;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public interface SystemRepository extends JpaRepository<System, Long> {
    Optional<System> findBySystemName(String systemName);

    Optional<System> findFirstBySystemNameOrderByIdAsc(String systemName);

    Optional<System> findFirstBySystemNameAndSystemAbbreviationOrderByIdAsc(
            String systemName, String systemAbbreviation);

    @Query("SELECT s FROM System s " +
            "WHERE s.systemAbbreviation IS NOT NULL " +
            "AND TRIM(s.systemAbbreviation) = :subsystemName " +
            "ORDER BY s.id")
    List<System> findBySystemAbbreviationTrimmed(@Param("subsystemName") String subsystemName);

    List<System> findByBusinessLineIn(Collection<String> businessLines);

    Optional<System> findByIdAndBusinessLineIn(Long id, Collection<String> businessLines);

    @Query("SELECT DISTINCT s.businessLine FROM System s WHERE s.businessLine IS NOT NULL AND TRIM(s.businessLine) <> '' ORDER BY s.businessLine")
    List<String> findDistinctBusinessLines();

    long countByBusinessLineId(Long businessLineId);

    List<System> findByBusinessLineId(Long businessLineId);

    Optional<System> findBySastSystemId(Long sastSystemId);
}
