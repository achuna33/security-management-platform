package com.codeaudit.code_audit_backend.integration.vulnops;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface SystemMappingRepository extends JpaRepository<SystemMapping, Long> {

    Optional<SystemMapping> findBySastSystemId(Long sastSystemId);

    Optional<SystemMapping> findByVulnOpsSystemId(Long vulnOpsSystemId);

    List<SystemMapping> findByStatus(String status);
}
