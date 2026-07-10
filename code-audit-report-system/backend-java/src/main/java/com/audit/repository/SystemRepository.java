package com.audit.repository;

import com.audit.model.System;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public interface SystemRepository extends JpaRepository<System, Long> {
    Optional<System> findBySystemName(String systemName);

    List<System> findByBusinessLineIn(Collection<String> businessLines);

    Optional<System> findByIdAndBusinessLineIn(Long id, Collection<String> businessLines);

    @Query("SELECT DISTINCT s.businessLine FROM System s WHERE s.businessLine IS NOT NULL AND TRIM(s.businessLine) <> '' ORDER BY s.businessLine")
    List<String> findDistinctBusinessLines();

    long countByBusinessLineId(Long businessLineId);

    List<System> findByBusinessLineId(Long businessLineId);

    Optional<System> findBySastSystemId(Long sastSystemId);
}