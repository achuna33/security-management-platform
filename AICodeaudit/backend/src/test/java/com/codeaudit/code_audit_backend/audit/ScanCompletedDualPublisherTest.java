package com.codeaudit.code_audit_backend.audit;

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

import com.codeaudit.code_audit_backend.eventbus.EventBusProperties;
import com.codeaudit.code_audit_backend.eventbus.RedisStreamEventBus;
import com.codeaudit.common.event.AuditEvents;

class ScanCompletedDualPublisherTest {

    @SuppressWarnings("unchecked")
    private final ObjectProvider<RedisStreamEventBus> eventBusProvider = mock(ObjectProvider.class);
    private final RedisStreamEventBus eventBus = mock(RedisStreamEventBus.class);
    private EventBusProperties properties;
    private ScanCompletedDualPublisher publisher;

    @BeforeEach
    void setUp() {
        properties = new EventBusProperties();
        publisher = new ScanCompletedDualPublisher(eventBusProvider, properties, new ScanEventRoutingPolicy(properties));
    }

    @Test
    void shouldSkipWhenDisabled() {
        properties.setScanCompletedDualPublish(false);

        publisher.publishIfEnabled(1L, 2L, "COMPLETED", 7);

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldSkipWhenEventBusAbsent() {
        properties.setScanCompletedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(null);

        publisher.publishIfEnabled(1L, 2L, "COMPLETED", 7);

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldPublishWithContractPayload() {
        properties.setScanCompletedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);

        publisher.publishIfEnabled(1001L, 3L, "COMPLETED", 12);

        @SuppressWarnings("rawtypes")
        ArgumentCaptor<Map> captor = ArgumentCaptor.forClass(Map.class);
        verify(eventBus).publish(eq(AuditEvents.SCAN_COMPLETED), captor.capture(), eq("1001"));
        Map<String, Object> payload = captor.getValue();
        org.junit.jupiter.api.Assertions.assertEquals(1001L, payload.get("taskId"));
        org.junit.jupiter.api.Assertions.assertEquals(3L, payload.get("projectId"));
        org.junit.jupiter.api.Assertions.assertEquals("COMPLETED", payload.get("status"));
        org.junit.jupiter.api.Assertions.assertEquals(12, payload.get("findingCount"));
    }

    @Test
    void shouldOmitNullFindingCountAndSwallowFailure() {
        properties.setScanCompletedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(eventBus.publish(anyString(), any(Map.class), anyString()))
                .thenThrow(new IllegalStateException("redis down"));

        org.junit.jupiter.api.Assertions.assertDoesNotThrow(
                () -> publisher.publishIfEnabled(2L, 3L, "FAILED", null));
    }
}
