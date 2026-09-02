package com.audit.repository;

import com.audit.model.SastIntegrationConfig;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface SastIntegrationConfigRepository extends JpaRepository<SastIntegrationConfig, Long> {
    Optional<SastIntegrationConfig> findTopByOrderByUpdatedAtDesc();
}
