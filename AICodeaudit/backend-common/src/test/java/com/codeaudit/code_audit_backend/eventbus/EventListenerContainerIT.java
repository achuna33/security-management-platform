package com.codeaudit.code_audit_backend.eventbus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

import com.codeaudit.common.event.AuditEvents;

/**
 * EventListenerContainer 真实 Redis 集成验证（微服务改造 M1 消费侧基建）：
 * 常驻消费循环 ensureConsumerGroup → pollWithIds → dispatch 去重 → ACK
 * 与"handler 异常不 ACK 留 pending"语义，此前仅有 mock 单测覆盖。
 *
 * <p>独立端口 127.0.0.1:16379（M0 约定：IT 不复用 6379 开发库）；
 * 不可达时自动跳过（CI 无 Redis 保持绿）。本地验证：
 * {@code docker run -d -p 16379:6379 redis:7-alpine}。
 *
 * <p>每条用例使用独立消费组隔离 pending 视图；eventId 为发布时生成的
 * UUID，跨用例不去重冲突。
 */
class EventListenerContainerIT {

    private static final String REDIS_HOST = "127.0.0.1";
    private static final int REDIS_PORT = 16379;

    private static LettuceConnectionFactory connectionFactory;
    private static StringRedisTemplate redisTemplate;

    private EventBusProperties properties;
    private RedisStreamEventBus eventBus;
    private EventListenerContainer container;

    @BeforeAll
    static void setUpRedis() {
        assumeTrue(isRedisReachable(), "dedicated IT redis (16379) not available, skipping IT");
        connectionFactory = new LettuceConnectionFactory(new RedisStandaloneConfiguration(REDIS_HOST, REDIS_PORT));
        connectionFactory.afterPropertiesSet();
        redisTemplate = new StringRedisTemplate(connectionFactory);
    }

    @AfterAll
    static void tearDownRedis() {
        if (connectionFactory != null) {
            connectionFactory.destroy();
        }
    }

    @AfterEach
    void stopContainer() {
        if (container != null) {
            container.stop();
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

    private void startContainerWith(EventConsumerHandler handler) {
        startContainerWith(handler, new EventBusProperties());
    }

    private void startContainerWith(EventConsumerHandler handler, EventBusProperties base) {
        properties = base;
        properties.setEnabled(true);
        properties.setProducer("it-container");
        properties.setConsumerGroup("it-listener-" + System.nanoTime());
        eventBus = new RedisStreamEventBus(redisTemplate, properties);

        @SuppressWarnings("unchecked")
        ObjectProvider<RedisStreamEventBus> eventBusProvider = mock(ObjectProvider.class);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        EventSubscription subscription = new EventSubscription() {
            @Override
            public String getStream() {
                return AuditEvents.SCAN_COMPLETED;
            }

            @Override
            public EventConsumerHandler getHandler() {
                return handler;
            }
        };
        @SuppressWarnings("unchecked")
        ObjectProvider<EventSubscription> subscriptionProvider = mock(ObjectProvider.class);
        when(subscriptionProvider.stream()).thenReturn(Stream.of(subscription));

        container = new EventListenerContainer(eventBusProvider, properties, subscriptionProvider);
        container.start();
        assertTrue(container.isRunning(), "container should start with enabled bus + one subscription");
    }

    private Map<String, Object> payload(long taskId) {
        Map<String, Object> payload = new HashMap<String, Object>();
        payload.put("taskId", taskId);
        return payload;
    }

    private long pendingOf(String stream) {
        return redisTemplate.opsForStream()
                .pending(stream, properties.getConsumerGroup())
                .getTotalPendingMessages();
    }

    private static void await(String what, long timeoutMillis, Check check) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMillis;
        while (System.currentTimeMillis() < deadline) {
            if (check.done()) {
                return;
            }
            Thread.sleep(100L);
        }
        throw new AssertionError("timed out waiting for: " + what);
    }

    private interface Check {
        boolean done();
    }

    @Test
    void containerShouldConsumeAckAndLeaveNoPending() throws Exception {
        CountDownLatch handled = new CountDownLatch(2);
        startContainerWith(envelope -> handled.countDown());

        eventBus.publish(AuditEvents.SCAN_COMPLETED, payload(101L), "101");
        eventBus.publish(AuditEvents.SCAN_COMPLETED, payload(102L), "102");

        await("2 events dispatched", 10_000L, () -> container.getDispatchedTotal() >= 2);
        assertEquals(0, handled.getCount(), "both events should reach the handler");
        await("pending drained", 5_000L, () -> pendingOf(AuditEvents.SCAN_COMPLETED) == 0L);
        assertTrue(container.getFailedByStream().isEmpty(), "no failure expected");
    }

    @Test
    void failingHandlerShouldLeaveMessagePendingWithoutAck() throws Exception {
        AtomicInteger attempts = new AtomicInteger();
        startContainerWith(envelope -> {
            attempts.incrementAndGet();
            throw new IllegalStateException("it-boom");
        });

        eventBus.publish(AuditEvents.SCAN_COMPLETED, payload(201L), "201");

        await("1 failed dispatch", 10_000L,
                () -> container.getFailedByStream()
                        .getOrDefault(AuditEvents.SCAN_COMPLETED, new AtomicInteger()).get() >= 1);
        // 不 ACK：消息留在 pending，等待租约回收（默认租约 60s，本用例不触发）
        assertEquals(1L, pendingOf(AuditEvents.SCAN_COMPLETED),
                "failed message must stay pending (no ACK)");
        // ">" 只投新消息：租约未到期前不会重投，失败计数保持 1
        Thread.sleep(700L);
        assertEquals(1, attempts.get(), "pending message must not be redelivered before lease expires");
    }

    @Test
    void leaseRecoveryShouldRetryStalePendingAndAck() throws Exception {
        // 短租约 + 快扫描：handler 首次失败、接管重投后成功
        EventBusProperties tuned = new EventBusProperties();
        tuned.setLeaseMillis(400L);
        tuned.setLeaseRecoveryIntervalMillis(200L);
        AtomicInteger attempts = new AtomicInteger();
        startContainerWith(envelope -> {
            if (attempts.incrementAndGet() == 1) {
                throw new IllegalStateException("transient-it-boom");
            }
        }, tuned);

        eventBus.publish(AuditEvents.SCAN_COMPLETED, payload(401L), "401");

        // 首次失败计入 failedByStream，去重占位被释放（dispatch 修复点）
        await("first attempt failed", 10_000L,
                () -> container.getFailedByStream()
                        .getOrDefault(AuditEvents.SCAN_COMPLETED, new AtomicInteger()).get() >= 1);
        // 租约到期后接管重投成功：dispatch 成功 + ACK + pending 清零
        await("lease recovery redelivers and succeeds", 15_000L,
                () -> container.getDispatchedTotal() >= 1);
        await("pending drained after recovery", 5_000L,
                () -> pendingOf(AuditEvents.SCAN_COMPLETED) == 0L);
        assertTrue(container.getRecoveredTotal() >= 1, "recovery claim should be counted");
        assertTrue(attempts.get() >= 2, "handler must be retried after lease recovery");
    }
}
