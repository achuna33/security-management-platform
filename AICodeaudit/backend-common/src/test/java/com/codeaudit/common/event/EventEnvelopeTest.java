package com.codeaudit.common.event;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

class EventEnvelopeTest {

    @Test
    void ofShouldFillEnvelopeAndValidate() {
        Map<String, Object> payload = new HashMap<String, Object>();
        payload.put("taskId", 42L);
        payload.put("engine", "JAVA_DEEP");

        EventEnvelope envelope = EventEnvelope.of(
                AuditEvents.SCAN_REQUESTED, "platform-core", "42", "req-abc", payload);

        assertNotNull(envelope.getEventId());
        assertEquals(AuditEvents.SCAN_REQUESTED, envelope.getEventType());
        assertNotNull(envelope.getOccurredAt());
        assertEquals("platform-core", envelope.getProducer());
        assertEquals("42", envelope.getPartitionKey());
        assertEquals("req-abc", envelope.getTraceId());
        assertEquals(EventEnvelope.CURRENT_SCHEMA_VERSION, envelope.getPayloadSchemaVersion());
        assertEquals(payload, envelope.getPayload());
        envelope.validate();
    }

    @Test
    void ofShouldAcceptNullPayloadAsEmptyMapAndNullTraceId() {
        EventEnvelope envelope = EventEnvelope.of(
                AuditEvents.ARTIFACT_STORED, "platform-core", "p-1", null, null);
        assertTrue(envelope.getPayload().isEmpty());
        envelope.validate();
    }

    @Test
    void validateShouldRejectMissingRequiredFields() {
        EventEnvelope envelope = new EventEnvelope();
        assertThrows(IllegalArgumentException.class, new org.junit.jupiter.api.function.Executable() {
            @Override
            public void execute() {
                envelope.validate();
            }
        });
    }

    @Test
    void validateShouldRejectNonPrefixedEventType() {
        EventEnvelope envelope = EventEnvelope.of(AuditEvents.SCAN_REQUESTED, "p", "k", null, null);
        envelope.setEventType("scan.requested");
        assertThrows(IllegalArgumentException.class, new org.junit.jupiter.api.function.Executable() {
            @Override
            public void execute() {
                envelope.validate();
            }
        });
    }

    @Test
    void knownEventNamesShouldAllStartWithPrefix() {
        for (String name : AuditEvents.all()) {
            assertTrue(name.startsWith(EventEnvelope.EVENT_TYPE_PREFIX), "bad event name: " + name);
            assertTrue(AuditEvents.isKnown(name));
        }
    }
}
