package com.codeaudit.code_audit_backend.eventbus;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.MDC;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.RedisSystemException;
import org.springframework.data.redis.connection.stream.MapRecord;
import org.springframework.data.redis.connection.stream.ReadOffset;
import org.springframework.data.redis.core.StreamOperations;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import com.codeaudit.code_audit_backend.utils.MdcConstants;
import com.codeaudit.common.event.AuditEvents;
import com.codeaudit.common.event.EventEnvelope;

/**
 * 事件总线纯单测（Mock Redis，无外部依赖；真实 Redis round-trip 见 RedisStreamEventBusIT）。
 */
class RedisStreamEventBusTest {

    private StringRedisTemplate redisTemplate;
    @SuppressWarnings("rawtypes")
    private StreamOperations streamOperations;
    @SuppressWarnings("rawtypes")
    private ValueOperations valueOperations;
    private EventBusProperties properties;
    private RedisStreamEventBus eventBus;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        redisTemplate = mock(StringRedisTemplate.class);
        streamOperations = mock(StreamOperations.class);
        valueOperations = mock(ValueOperations.class);
        when(redisTemplate.opsForStream()).thenReturn(streamOperations);
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        properties = new EventBusProperties();
        properties.setProducer("unit-test-producer");
        properties.setConsumerGroup("unit-test-group");
        properties.setDedupTtlSeconds(60);
        eventBus = new RedisStreamEventBus(redisTemplate, properties);
    }

    @AfterEach
    void clearMdc() {
        MDC.remove(MdcConstants.REQUEST_ID);
    }

    @Test
    void ensureConsumerGroupShouldIgnoreOnlyAnExistingGroup() {
        when(redisTemplate.hasKey(AuditEvents.SCAN_REQUESTED)).thenReturn(true);
        when(streamOperations.createGroup(eq(AuditEvents.SCAN_REQUESTED), any(ReadOffset.class),
                eq(properties.getConsumerGroup())))
                .thenThrow(new RedisSystemException("Error in execution",
                        new IllegalStateException("BUSYGROUP Consumer Group name already exists")));

        assertDoesNotThrow(() -> eventBus.ensureConsumerGroup(AuditEvents.SCAN_REQUESTED));
    }

    @Test
    void ensureConsumerGroupShouldPropagateConnectionFailure() {
        RedisConnectionFailureException failure = new RedisConnectionFailureException("Redis unavailable");
        when(redisTemplate.hasKey(AuditEvents.SCAN_REQUESTED)).thenThrow(failure);

        assertSame(failure, assertThrows(RedisConnectionFailureException.class,
                () -> eventBus.ensureConsumerGroup(AuditEvents.SCAN_REQUESTED)));
        verify(streamOperations, never()).createGroup(anyString(), any(ReadOffset.class), anyString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"NOPERM no permissions to run XGROUP", "WRONGTYPE wrong key type",
            "ERR unexpected failure mentioning BUSYGROUP"})
    void ensureConsumerGroupShouldPropagateOtherCommandErrors(String message) {
        when(redisTemplate.hasKey(AuditEvents.SCAN_REQUESTED)).thenReturn(true);
        RedisSystemException failure = new RedisSystemException("Error in execution",
                new IllegalStateException(message));
        when(streamOperations.createGroup(eq(AuditEvents.SCAN_REQUESTED), any(ReadOffset.class),
                eq(properties.getConsumerGroup()))).thenThrow(failure);

        assertSame(failure, assertThrows(RedisSystemException.class,
                () -> eventBus.ensureConsumerGroup(AuditEvents.SCAN_REQUESTED)));
    }

    @Test
    void publishShouldWriteEnvelopeJsonToEventNamedStream() {
        MDC.put(MdcConstants.REQUEST_ID, "trace-001");
        Map<String, Object> payload = new HashMap<String, Object>();
        payload.put("taskId", 42L);

        EventEnvelope published = eventBus.publish(AuditEvents.SCAN_REQUESTED, payload, "42");

        assertEquals(AuditEvents.SCAN_REQUESTED, published.getEventType());
        assertEquals("unit-test-producer", published.getProducer());
        assertEquals("42", published.getPartitionKey());
        assertEquals("trace-001", published.getTraceId());
        verify(streamOperations).add(eq(AuditEvents.SCAN_REQUESTED), any(Map.class));
    }

    @Test
    void publishShouldRejectUnknownEventType() {
        assertThrows(IllegalArgumentException.class,
                () -> eventBus.publish("evt.not.registered", Collections.emptyMap(), null));
        verify(streamOperations, never()).add(anyString(), any(Map.class));
    }

    @Test
    void buildRecordMapShouldContainSerializableEnvelope() {
        Map<String, String> record = eventBus.buildRecordMap(AuditEvents.ARTIFACT_STORED,
                Collections.<String, Object>singletonMap("sha256", "abc"), "p-1", "trace-9");

        assertEquals(1, record.size());
        String json = record.get(RedisStreamEventBus.ENVELOPE_FIELD);
        assertNotNull(json);
        assertTrue(json.contains("\"eventType\":\"evt.artifact.stored\""));
        assertTrue(json.contains("\"traceId\":\"trace-9\""));
        assertTrue(json.contains("\"sha256\":\"abc\""));
    }

    @Test
    void parseEnvelopeShouldRoundTripFromStreamRecord() {
        Map<String, String> record = eventBus.buildRecordMap(AuditEvents.SCAN_COMPLETED,
                Collections.<String, Object>singletonMap("findingCount", 3), "t-7", null);
        MapRecord<String, Object, Object> mapRecord = MapRecord.create("evt.scan.completed",
                Collections.<Object, Object>unmodifiableMap(new HashMap<Object, Object>(record)));

        EventEnvelope envelope = RedisStreamEventBus.parseEnvelope(mapRecord);

        envelope.validate();
        assertEquals(AuditEvents.SCAN_COMPLETED, envelope.getEventType());
        assertEquals(3, envelope.getPayload().get("findingCount"));
    }

    @Test
    void parseEnvelopeShouldRejectMissingField() {
        MapRecord<String, Object, Object> broken = MapRecord.create("s",
                Collections.<Object, Object>singletonMap("other", "x"));
        assertThrows(IllegalArgumentException.class, () -> RedisStreamEventBus.parseEnvelope(broken));
    }

    @Test
    void dispatchShouldInvokeHandlerOnlyOncePerEventId() throws Exception {
        when(valueOperations.setIfAbsent(anyString(), anyString(), any(Duration.class)))
                .thenReturn(true)
                .thenReturn(false);
        final AtomicInteger handled = new AtomicInteger();
        Map<String, EventConsumerHandler> handlers = Collections.singletonMap(AuditEvents.FINDING_CONFIRMED,
                (EventConsumerHandler) envelope -> handled.incrementAndGet());

        EventEnvelope envelope = EventEnvelope.of(AuditEvents.FINDING_CONFIRMED, "finding-registry", "f-1", null, null);

        assertTrue(eventBus.dispatch(envelope, handlers));
        assertFalse(eventBus.dispatch(envelope, handlers)); // 重复事件被去重
        assertEquals(1, handled.get());
    }

    @Test
    void dispatchShouldSkipSilentlyWhenNoHandlerRegistered() throws Exception {
        when(valueOperations.setIfAbsent(anyString(), anyString(), any(Duration.class))).thenReturn(true);
        EventEnvelope envelope = EventEnvelope.of(AuditEvents.SCA_COMPLETED, "sca-intel", "s-1", null, null);

        assertFalse(eventBus.dispatch(envelope, Collections.<String, EventConsumerHandler>emptyMap()));
    }

    @Test
    void dispatchShouldReleaseDedupWhenHandlerFailsSoRetryCanReacquire() throws Exception {
        // 首次占位成功、handler 失败；释放后第二次占位再次成功、handler 成功
        when(valueOperations.setIfAbsent(anyString(), anyString(), any(Duration.class)))
                .thenReturn(true)
                .thenReturn(true);
        final AtomicInteger attempts = new AtomicInteger();
        Map<String, EventConsumerHandler> handlers = Collections.singletonMap(AuditEvents.FINDING_CONFIRMED,
                (EventConsumerHandler) envelope -> {
                    if (attempts.incrementAndGet() == 1) {
                        throw new IllegalStateException("transient");
                    }
                });
        EventEnvelope envelope = EventEnvelope.of(AuditEvents.FINDING_CONFIRMED, "finding-registry", "f-2", null, null);

        // 第一次：handler 抛异常 → 去重占位被释放、异常向上抛
        assertThrows(IllegalStateException.class, () -> eventBus.dispatch(envelope, handlers));
        verify(redisTemplate).delete("evt:dedup:" + envelope.getEventId());

        // 第二次（租约接管重投）：去重键已释放，可重新占位并执行成功
        assertTrue(eventBus.dispatch(envelope, handlers));
        assertEquals(2, attempts.get(), "重投应真正重试 handler");
    }
}
