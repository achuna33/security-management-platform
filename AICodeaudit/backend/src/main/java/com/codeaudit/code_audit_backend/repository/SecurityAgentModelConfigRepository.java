package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.SecurityAgentModelConfig;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface SecurityAgentModelConfigRepository extends JpaRepository<SecurityAgentModelConfig, Long> {
    Optional<SecurityAgentModelConfig> findTopByOrderByIdAsc();
}
