package com.codeaudit.code_audit_backend.vulnintel;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface VulnIntelSyncRunRepository extends JpaRepository<VulnIntelSyncRun, Long> {

    Optional<VulnIntelSyncRun> findFirstByEcosystemAndStatusOrderByStartedAtDesc(String ecosystem, String status);

    Optional<VulnIntelSyncRun> findFirstByStatusOrderByStartedAtDesc(String status);

    List<VulnIntelSyncRun> findByStatus(String status);

    org.springframework.data.domain.Page<VulnIntelSyncRun> findAllByOrderByStartedAtDesc(
            org.springframework.data.domain.Pageable pageable);

    List<VulnIntelSyncRun> findTop5ByEcosystemOrderByStartedAtDesc(String ecosystem);
}
