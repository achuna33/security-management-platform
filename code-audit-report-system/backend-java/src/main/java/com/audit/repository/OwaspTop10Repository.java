package com.audit.repository;

import com.audit.model.OwaspTop10;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface OwaspTop10Repository extends JpaRepository<OwaspTop10, Long> {
    List<OwaspTop10> findBySeverity(String severity);
    Optional<OwaspTop10> findByCategory(String category);
    Optional<OwaspTop10> findByName(String name);
}