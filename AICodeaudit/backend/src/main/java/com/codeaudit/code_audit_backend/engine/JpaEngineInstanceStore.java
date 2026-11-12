package com.codeaudit.code_audit_backend.engine;

import com.codeaudit.code_audit_backend.model.EngineInstance;
import com.codeaudit.code_audit_backend.repository.EngineInstanceRepository;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;

@Component
public class JpaEngineInstanceStore implements EngineInstanceStore {

    private final EngineInstanceRepository repository;

    public JpaEngineInstanceStore(EngineInstanceRepository repository) {
        this.repository = repository;
    }

    @Override
    public EngineInstance findByEngineCodeAndInstanceKey(String engineCode, String instanceKey) {
        return repository.findByEngineCodeAndInstanceKey(engineCode, instanceKey).orElse(null);
    }

    @Override
    public EngineInstance save(EngineInstance instance) {
        return repository.save(instance);
    }

    @Override
    @Transactional
    public void delete(EngineInstance instance) {
        repository.delete(instance);
    }

    @Override
    public List<EngineInstance> findAll() {
        return repository.findAll();
    }

    @Override
    public List<EngineInstance> findOnlineWithHeartbeatBefore(Instant cutoff) {
        return repository.findByStatusAndLastHeartbeatAtBefore(EngineInstance.STATUS_ONLINE, cutoff);
    }

    @Override
    @Transactional
    public int markOfflineIfStillOnlineAndStale(Long id, Instant cutoff, String reason, Instant now) {
        return repository.markOfflineIfStillOnlineAndStale(id, cutoff, reason, now);
    }
}
