package com.codeaudit.code_audit_backend.eventbus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

import com.codeaudit.common.event.AuditEvents;
import com.codeaudit.common.event.EventEnvelope;

/**
 * 事件总线 Redis round-trip 集成测试（微服务改造 M0 验收：
 * "evt.scan.requested 空载事件收发"真实链路）。
 *
 * <p>本机 127.0.0.1:6379 不可达时自动跳过（CI 无 Redis 保持绿）；
 * 本地验证：docker compose -f docker-compose.redis.yml up -d redis。
 */
class RedisStreamEventBusIT {

    private static final String REDIS_HOST = "127.0.0.1";
    private static final int REDIS_PORT = 6379;

    private static LettuceConnectionFactory connectionFactory;
    private static StringRedisTemplate redisTemplate;
    private static RedisStreamEventBus eventBus;
    private static String consumerName;

    @BeforeAll
    static void setUpRedis() {
        assumeTrue(isRedisReachable(), "local redis not available, skipping IT");
        connectionFactory = new LettuceConnectionFactory(new RedisStandaloneConfiguration(REDIS_HOST, REDIS_PORT));
        connectionFactory.afterPropertiesSet();
        redisTemplate = new StringRedisTemplate(connectionFactory);
        EventBusProperties properties = new EventBusProperties();
        properties.setEnabled(true);
        properties.setProducer("it-producer");
        properties.setConsumerGroup("it-group-" + System.currentTimeMillis());
        eventBus = new RedisStreamEventBus(redisTemplate, properties);
        consumerName = "it-consumer";
        eventBus.ensureConsumerGroup(AuditEvents.SCAN_REQUESTED);
    }

    @AfterAll
    static void tearDownRedis() {
        if (connectionFactory != null) {
            connectionFactory.destroy();
        }
    }

    private static boolean isRedisReachable() {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(REDIS_HOST, REDIS_PORT), 500);
            return true;
        } catch (Exception ex) {
            return false;
        }
    }

    @Test
    void scanRequestedEventShouldRoundTripThroughRedisStream() throws Exception {
        eventBus.ensureConsumerGroup(AuditEvents.SCAN_REQUESTED);
        Map<String, Object> payload = new HashMap<String, Object>();
        payload.put("taskId", 7L);
        payload.put("projectId", 3L);
        payload.put("engine", "JAVA_DEEP");
        payload.put("artifactUri", "local:abc123.jar");
        EventEnvelope published = eventBus.publish(AuditEvents.SCAN_REQUESTED, payload, "7");

        List<EventEnvelope> received = drain(AuditEvents.SCAN_REQUESTED);

        assertFalse(received.isEmpty(), "should receive at least the event just published");
        EventEnvelope match = null;
        for (EventEnvelope envelope : received) {
            if (published.getEventId().equals(envelope.getEventId())) {
                match = envelope;
            }
        }
        assertTrue(match != null, "published eventId should round-trip");
        assertEquals("it-producer", match.getProducer());
        assertEquals("7", match.getPartitionKey());
        assertEquals("JAVA_DEEP", match.getPayload().get("engine"));
        match.validate();
    }

    @Test
    void dispatchShouldDeduplicateByEventIdAcrossPolls() throws Exception {
        eventBus.ensureConsumerGroup(AuditEvents.ARTIFACT_STORED);
        EventEnvelope published = eventBus.publish(AuditEvents.ARTIFACT_STORED,
                Collections.<String, Object>singletonMap("sha256", "deadbeef"), "p-it");

        List<EventEnvelope> first = drain(AuditEvents.ARTIFACT_STORED);
        List<EventEnvelope> second = drain(AuditEvents.ARTIFACT_STORED);

        boolean seenFirst = false;
        for (EventEnvelope envelope : first) {
            if (published.getEventId().equals(envelope.getEventId())) {
                seenFirst = true;
            }
        }
        assertTrue(seenFirst, "first poll should contain the published event");
        assertTrue(second.isEmpty(), "second poll should not re-deliver (consumer group semantics)");

        // eventId 去重：同一信封重复 dispatch 只处理一次
        final AtomicInteger handled = new AtomicInteger();
        Map<String, EventConsumerHandler> handlers = Collections.singletonMap(AuditEvents.ARTIFACT_STORED,
                (EventConsumerHandler) envelope -> handled.incrementAndGet());
        assertTrue(eventBus.dispatch(published, handlers));
        assertFalse(eventBus.dispatch(published, handlers));
        assertEquals(1, handled.get());
    }

    private List<EventEnvelope> drain(String stream) {
        List<EventEnvelope> all = new java.util.ArrayList<EventEnvelope>();
        List<EventEnvelope> batch = eventBus.poll(stream, consumerName);
        while (!batch.isEmpty()) {
            all.addAll(batch);
            batch = eventBus.poll(stream, consumerName);
        }
        return all;
    }
}
