package com.codeaudit.code_audit_backend.vulnintel;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

public interface VulnIntelSyncRunRepository extends JpaRepository<VulnIntelSyncRun, Long> {

    /**
     * 原子条件置失败：单语句完成读-判-写，避免实体 read-modify-write 竞态，
     * 也避免在已被其他事务锁定的行上长时间排队。
     */
    @Modifying
    @Transactional
    @Query("UPDATE VulnIntelSyncRun r SET r.status = 'failed', r.finishedAt = :now, "
            + "r.errorMessage = :reason, r.syncStage = 'done', r.currentEcosystem = null "
            + "WHERE r.id = :id AND r.status = 'running'")
    int markRunFailedIfRunning(@Param("id") Long id, @Param("now") LocalDateTime now,
            @Param("reason") String reason);

    Optional<VulnIntelSyncRun> findFirstByEcosystemAndStatusOrderByStartedAtDesc(String ecosystem, String status);

    Optional<VulnIntelSyncRun> findFirstByStatusOrderByStartedAtDesc(String status);

    List<VulnIntelSyncRun> findByStatus(String status);

    org.springframework.data.domain.Page<VulnIntelSyncRun> findAllByOrderByStartedAtDesc(
            org.springframework.data.domain.Pageable pageable);

    List<VulnIntelSyncRun> findTop5ByEcosystemOrderByStartedAtDesc(String ecosystem);
}
