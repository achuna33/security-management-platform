package com.codeaudit.code_audit_backend.agent.record;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class AgentExecutionEventWriter {
    private final AgentExecutionEventRepository repository;

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void save(AgentExecutionEvent event) {
        repository.saveAndFlush(event);
    }
}
