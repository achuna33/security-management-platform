package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.EngineInstance;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface EngineInstanceRepository extends JpaRepository<EngineInstance, Long> {

    Optional<EngineInstance> findByEngineCodeAndInstanceKey(String engineCode, String instanceKey);

    List<EngineInstance> findByStatus(String status);

    List<EngineInstance> findByStatusAndLastHeartbeatAtBefore(String status, Instant cutoff);

    @Modifying
    @Query("update EngineInstance e set e.status = 'OFFLINE', e.offlineReason = :reason, "
            + "e.lastOfflineAt = :now where e.id = :id and e.status = 'ONLINE' "
            + "and e.lastHeartbeatAt < :cutoff")
    int markOfflineIfStillOnlineAndStale(@Param("id") Long id,
                                         @Param("cutoff") Instant cutoff,
                                         @Param("reason") String reason,
                                         @Param("now") Instant now);
}
