package com.codeaudit.code_audit_backend.finding;

import lombok.Getter;
import org.springframework.context.ApplicationEvent;

import java.util.HashMap;
import java.util.Map;

@Getter
public class FindingDomainEvent extends ApplicationEvent {

    private final String eventType;
    private final Long projectId;
    private final Map<String, Object> payload;

    public FindingDomainEvent(Object source, String eventType, Long projectId, Map<String, Object> payload) {
        super(source);
        this.eventType = eventType;
        this.projectId = projectId;
        this.payload = payload != null ? payload : new HashMap<String, Object>();
    }
}
