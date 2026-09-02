package com.audit.repository;

import com.audit.model.SlaPolicy;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface SlaPolicyRepository extends JpaRepository<SlaPolicy, Long> {
    List<SlaPolicy> findAllByOrderByFixDaysAsc();
    Optional<SlaPolicy> findBySeverity(String severity);
    List<SlaPolicy> findByEnabledTrue();
}
