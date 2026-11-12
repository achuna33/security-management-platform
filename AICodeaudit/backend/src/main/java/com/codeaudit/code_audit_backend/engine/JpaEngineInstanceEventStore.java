package com.codeaudit.code_audit_backend.engine;

import com.codeaudit.code_audit_backend.model.EngineInstanceEvent;
import com.codeaudit.code_audit_backend.repository.EngineInstanceEventRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.Instant;
import java.util.List;

@Component
public class JpaEngineInstanceEventStore implements EngineInstanceEventStore {

    private final EngineInstanceEventRepository repository;

    public JpaEngineInstanceEventStore(EngineInstanceEventRepository repository) {
        this.repository = repository;
    }

    @Override
    public EngineInstanceEvent save(EngineInstanceEvent event) {
        return repository.save(event);
    }

    @Override
    public List<EngineInstanceEvent> findRecent(String engineCode, int limit) {
        int capped = Math.max(1, Math.min(limit, 200));
        PageRequest page = PageRequest.of(0, capped);
        if (StringUtils.hasText(engineCode)) {
            return repository.findByEngineCodeOrderByOccurredAtDescIdDesc(engineCode, page);
        }
        return repository.findByOrderByOccurredAtDescIdDesc(page);
    }

    @Override
    public long count() {
        return repository.count();
    }

    @Override
    @Transactional
    public int deleteOlderThan(Instant cutoff) {
        return repository.deleteByOccurredAtBefore(cutoff);
    }

    @Override
    @Transactional
    public int deleteForInstance(String engineCode, String instanceKey) {
        return repository.deleteByEngineCodeAndInstanceKey(engineCode, instanceKey);
    }
}
