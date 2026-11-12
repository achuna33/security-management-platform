package com.codeaudit.code_audit_backend.engine;

import com.codeaudit.code_audit_backend.model.EngineInstance;

import java.time.Instant;
import java.util.List;

public interface EngineInstanceStore {

    EngineInstance findByEngineCodeAndInstanceKey(String engineCode, String instanceKey);

    EngineInstance save(EngineInstance instance);

    void delete(EngineInstance instance);

    List<EngineInstance> findAll();

    List<EngineInstance> findOnlineWithHeartbeatBefore(Instant cutoff);

    int markOfflineIfStillOnlineAndStale(Long id, Instant cutoff, String reason, Instant now);
}
