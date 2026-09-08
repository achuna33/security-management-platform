package com.codeaudit.code_audit_backend.audit;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;

import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.eventbus.EventBusProperties;
import com.codeaudit.code_audit_backend.eventbus.RedisStreamEventBus;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import com.codeaudit.common.event.AuditEvents;

class ScanRequestedDualPublisherTest {

    @SuppressWarnings("unchecked")
    private final ObjectProvider<RedisStreamEventBus> eventBusProvider = mock(ObjectProvider.class);
    private final AuditTaskService auditTaskService = mock(AuditTaskService.class);
    private final RedisStreamEventBus eventBus = mock(RedisStreamEventBus.class);
    private EventBusProperties properties;
    private ScanRequestedDualPublisher publisher;

    @BeforeEach
    void setUp() {
        properties = new EventBusProperties();
        publisher = new ScanRequestedDualPublisher(eventBusProvider, properties, auditTaskService, new ScanEventRoutingPolicy(properties));
    }

    private AuditTaskDTO sampleTask() {
        AuditTaskDTO task = new AuditTaskDTO();
        task.setId(1001L);
        task.setProjectId(3L);
        task.setEngine("JAVA_DEEP");
        task.setFilePath("/app/uploads/7f3e9a2c-1.jar");
        return task;
    }

    @Test
    void shouldSkipWhenDualPublishDisabled() {
        properties.setEnabled(true);
        properties.setScanRequestedDualPublish(false);

        publisher.publishIfEnabled(1001L);

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldSkipWhenEventBusBeanAbsent() {
        properties.setScanRequestedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(null);

        publisher.publishIfEnabled(1001L);

        verify(auditTaskService, never()).getAuditTaskById(any(Long.class));
    }

    @Test
    void shouldPublishScanRequestedWithContractPayload() {
        properties.setScanRequestedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(auditTaskService.getAuditTaskById(1001L)).thenReturn(sampleTask());

        publisher.publishIfEnabled(1001L);

        @SuppressWarnings("rawtypes")
        ArgumentCaptor<Map> payloadCaptor = ArgumentCaptor.forClass(Map.class);
        verify(eventBus).publish(eq(AuditEvents.SCAN_REQUESTED), payloadCaptor.capture(), eq("1001"));
        Map<String, Object> payload = payloadCaptor.getValue();
        org.junit.jupiter.api.Assertions.assertEquals(1001L, payload.get("taskId"));
        org.junit.jupiter.api.Assertions.assertEquals(3L, payload.get("projectId"));
        org.junit.jupiter.api.Assertions.assertEquals("JAVA_DEEP", payload.get("engine"));
        org.junit.jupiter.api.Assertions.assertEquals("local:7f3e9a2c-1.jar", payload.get("artifactUri"));
    }

    @Test
    void shouldSwallowServiceFailure() {
        properties.setScanRequestedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(auditTaskService.getAuditTaskById(999L)).thenThrow(new IllegalStateException("db down"));

        assertDoesNotThrow(() -> publisher.publishIfEnabled(999L));

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldSkipSilentlyWhenTaskMissing() {
        properties.setScanRequestedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(auditTaskService.getAuditTaskById(404L)).thenReturn(null);

        publisher.publishIfEnabled(404L);

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }
}
